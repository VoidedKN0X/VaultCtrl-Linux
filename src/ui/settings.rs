// SPDX-License-Identifier: GPL-3.0-only
//! Settings, grouped as in the Bitwarden apps (account, security, vault, appearance) plus the Ctrl
//! series' parts (look, settings backup).

use adw::prelude::*;
use gtk::gio;
use zeroize::Zeroizing;

use crate::data::{prefs, store};
use crate::i18n::{f, t};
use crate::rt;
use crate::ui::lock as lock_ui;
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};

fn ask_pin(w: &Window, done: impl Fn(bool) + 'static) {
    let d = adw::AlertDialog::new(Some(t("Set a PIN")), Some(t("4 to 16 digits. The PIN unlocks VaultCtrl on this phone only; after 5 wrong PINs the master password is needed.")));
    let entry = gtk::PasswordEntry::builder().show_peek_icon(true).activates_default(true).placeholder_text(t("PIN")).build();
    crate::ui::hint::fits(&entry);
    entry.update_property(&[gtk::accessible::Property::Label(t("PIN"))]);
    let again = gtk::PasswordEntry::builder().show_peek_icon(true).activates_default(true).placeholder_text(t("Repeat the PIN")).build();
    crate::ui::hint::fits(&again);
    again.update_property(&[gtk::accessible::Property::Label(t("Repeat the PIN"))]);
    let restart = gtk::CheckButton::builder().active(prefs::load().pin_needs_password_on_restart).build();
    restart.set_child(Some(&gtk::Label::builder().label(t("Ask for the master password after VaultCtrl restarts")).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).xalign(0.0).build()));
    restart.update_property(&[gtk::accessible::Property::Label(t("Ask for the master password after VaultCtrl restarts"))]);
    let err = label("", &["error-text", "caption"]);
    err.set_visible(false);
    let b = vbox(8);
    b.append(&entry);
    b.append(&again);
    b.append(&restart);
    b.append(&err);
    d.set_extra_child(Some(&b));
    d.add_responses(&[("cancel", t("Cancel")), ("ok", t("Save"))]);
    d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    d.set_default_response(Some("ok"));
    d.set_close_response("cancel");
    let done = std::rc::Rc::new(done);
    let (w2, e2, a2, r2, err2, d2) = (w.clone(), entry.clone(), again.clone(), restart.clone(), err.clone(), d.clone());
    let done2 = done.clone();
    d.connect_response(None, move |_, r| {
        if r != "ok" {
            done2(false);
            return;
        }
        let pin = Zeroizing::new(e2.text().to_string());
        let ok = (lock_ui::PIN_MIN..=lock_ui::PIN_MAX).contains(&pin.len()) && pin.chars().all(|c| c.is_ascii_digit());
        if !ok || pin.as_str() != a2.text().as_str() {
            err2.set_label(if ok { t("The PINs don't match") } else { t("Use 4 to 16 digits") });
            err2.set_visible(true);
            d2.present(Some(w2.widget()));
            return;
        }
        let ask = r2.is_active();
        prefs::update(|p| p.pin_needs_password_on_restart = ask);
        let done3 = done2.clone();
        lock_ui::enable_pin(&w2, pin, !ask, move |ok| done3(ok));
    });
    d.present(Some(w.widget()));
    gtk::glib::idle_add_local_once(move || {
        entry.grab_focus();
    });
}

fn account_group(w: &Window) -> adw::PreferencesGroup {
    let g = group(Some(t("Account")), None);
    let a = w.session().map(|s| s.account()).unwrap_or_default();
    let host = url::Url::parse(&a.urls.vault).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    g.add(&row(Some("avatar-default-symbolic"), &a.email, Some(&host)));
    let sync = row(Some("view-refresh-symbolic"), t("Sync now"), None);
    sync.set_activatable(true);
    let set_sub = {
        let (sync, w) = (sync.clone(), w.clone());
        move || {
            let a = w.session().map(|s| s.account()).unwrap_or_default();
            let when = if a.last_sync > 0 { crate::ui::widgets::when(a.last_sync) } else { t("never").into() };
            sync.set_subtitle(&glib_escape(&if w.i().syncing.get() { t("Syncing…").to_string() } else { f("Last sync {when}", &[("when", &when)]) }));
        }
    };
    set_sub();
    {
        let w2 = w.clone();
        sync.connect_activated(move |_| w2.sync(false));
        let weak = sync.downgrade();
        w.subscribe(&sync, move |c| {
            if weak.upgrade().is_none() {
                return false;
            }
            if matches!(c, Changed::Syncing | Changed::Vault) {
                set_sub();
            }
            true
        });
    }
    g.add(&sync);
    let w2 = w.clone();
    g.add(&nav_row(t("Folders"), Some(t("Add, rename and delete folders")), Some("folder-symbolic"), move || w2.push(&crate::ui::folders::page(&w2))));
    let w2 = w.clone();
    g.add(&nav_row(t("Vault health"), Some(t("Weak, reused and exposed passwords")), Some("security-high-symbolic"), move || w2.push(&crate::ui::health::page(&w2))));
    let w2 = w.clone();
    g.add(&action_row(t("Lock now"), None, Some("system-lock-screen-symbolic"), move || w2.lock()));
    let w2 = w.clone();
    let out = action_row(t("Log out"), Some(t("Removes this account and its offline copy from this phone")), Some("system-shutdown-symbolic"), move || {
        lock_ui::ask_log_out(&w2);
    });
    g.add(&out);
    g
}

fn security_group(w: &Window, p: &prefs::Prefs) -> adw::PreferencesGroup {
    let g = group(Some(t("Security")), Some(t("Locking removes the keys and everything decrypted from memory. The offline copy on this phone stays encrypted, and sealed with a key from the keyring.")));
    let u = store::unlock_state();
    let w2 = w.clone();
    let pin = switch_row(t("Unlock with PIN"), Some(if u.pin_set && !store::pin_persistent() { t("Your master password is needed after VaultCtrl restarts") } else { t("Instead of the master password") }), Some("dialog-password-symbolic"), u.pin_set, move |on| {
        if on == store::unlock_state().pin_set {
            return;
        }
        if on {
            let (w3, w4) = (w2.clone(), w2.clone());
            let set = move || {
                let w = w3.clone();
                ask_pin(&w3, move |ok| {
                    if ok {
                        w.toast(t("PIN unlock is on"));
                    }
                    w.changed(Changed::Prefs);
                });
            };
            lock_ui::confirm_owner(&w2, set, move || w4.changed(Changed::Prefs));
        } else {
            lock_ui::disable_pin();
            w2.changed(Changed::Prefs);
        }
    });
    {
        let weak = pin.downgrade();
        w.subscribe(&pin, move |c| {
            let Some(r) = weak.upgrade() else { return false };
            if *c == Changed::Prefs && r.is_active() != store::unlock_state().pin_set {
                r.set_active(store::unlock_state().pin_set);
            }
            true
        });
    }
    g.add(&pin);
    let w2 = w.clone();
    let bio = switch_row(t("Unlock with fingerprint"), Some(t("The master password or PIN is still needed after the phone restarts and every 72 hours")), Some("auth-fingerprint-symbolic"), !u.bio_wrapped.is_empty(), move |on| {
        let has = !store::unlock_state().bio_wrapped.is_empty();
        if on == has {
            return;
        }
        if !on {
            lock_ui::disable_fingerprint();
            return;
        }
        // (A finger can be added with the phone's own PIN.)
        let (w3, w4) = (w2.clone(), w2.clone());
        let set = move || {
            let (w3, at) = (w3.clone(), lock_ui::locks());
            rt::spawn_local(async move {
                match lock_ui::enable_fingerprint(&w3, at).await {
                    Ok(()) => w3.toast(t("Fingerprint unlock is on")),
                    Err(e) => {
                        if !e.is_empty() {
                            w3.toast(&e);
                        }
                        w3.changed(Changed::Prefs);
                    }
                }
            });
        };
        lock_ui::confirm_owner(&w2, set, move || w4.changed(Changed::Prefs));
    });
    {
        let weak = bio.downgrade();
        w.subscribe(&bio, move |c| {
            let Some(r) = weak.upgrade() else { return false };
            let has = !store::unlock_state().bio_wrapped.is_empty();
            if *c == Changed::Prefs && r.is_active() != has {
                r.set_active(has);
            }
            true
        });
    }
    g.add(&bio);
    let opts: Vec<(String, String)> = [0i64, 60, 300, 900, 1800, 3600, 4 * 3600, -1, -2].iter().map(|s| (s.to_string(), lock_ui::timeout_label(*s))).collect();
    let w2 = w.clone();
    let w3 = w.clone();
    let ask = move |v: &str, yes: Box<dyn Fn()>| {
        if prefs::looser_timeout(v.parse().unwrap_or(900), prefs::load().vault_timeout) { lock_ui::confirm_owner(&w3, yes, || {}) } else { yes() }
    };
    g.add(&choice_row_asked(w.widget(), t("Vault timeout"), Some("alarm-symbolic"), opts, &p.vault_timeout.to_string(), ask, move |v| {
        let secs: i64 = v.parse().unwrap_or(900);
        prefs::update(|p| p.vault_timeout = secs);
        // Make (or remove) the never-lock copy of the key now.
        crate::data::guard::ask_again();
        if let (Some(s), true) = (w2.session(), secs == -2) {
            if let Some(k) = s.user_key() {
                // (A new key each time: one the keyring can't give back stays in the way otherwise.)
                crate::data::keys::delete(crate::data::keys::AUTO);
                match store::wrap_with(crate::data::keys::AUTO, &k.to_bytes()) {
                    Some(wr) => {
                        store::update_unlock(|u| u.auto_wrapped = wr);
                        w2.toast(t("The vault key is kept sealed in the keyring: anyone who can unlock this phone can open your vault."));
                    }
                    None => {
                        store::update_unlock(|u| u.auto_wrapped.clear());
                        w2.toast(t("Couldn't open the keyring. You still have to unlock at the next start."));
                    }
                }
            }
        } else if secs != -2 {
            crate::data::keys::delete(crate::data::keys::AUTO);
            store::update_unlock(|u| u.auto_wrapped.clear());
        }
    }));
    let w3 = w.clone();
    let ask = move |v: &str, yes: Box<dyn Fn()>| {
        if v == "lock" && prefs::load().timeout_action == "logout" { lock_ui::confirm_owner(&w3, yes, || {}) } else { yes() }
    };
    g.add(&choice_row_asked(w.widget(), t("Vault timeout action"), Some("system-shutdown-symbolic"), vec![("lock".into(), t("Lock").into()), ("logout".into(), t("Log out").into())], &p.timeout_action, ask, |v| {
        let v = v.to_string();
        prefs::update(|p| p.timeout_action = v.clone());
    }));
    let w2 = w.clone();
    let phone = switch_row(t("Lock when the phone locks"), None, Some("system-lock-screen-symbolic"), p.lock_with_phone, move |on| {
        if on == prefs::load().lock_with_phone {
            return;
        }
        if on {
            prefs::update(|p| p.lock_with_phone = true);
            return;
        }
        let w3 = w2.clone();
        let off = || {
            prefs::update(|p| p.lock_with_phone = false);
        };
        lock_ui::confirm_owner(&w2, off, move || w3.changed(Changed::Prefs));
    });
    {
        let weak = phone.downgrade();
        w.subscribe(&phone, move |c| {
            let Some(r) = weak.upgrade() else { return false };
            if *c == Changed::Prefs && r.is_active() != prefs::load().lock_with_phone {
                r.set_active(prefs::load().lock_with_phone);
            }
            true
        });
    }
    g.add(&phone);
    let clip_opts: Vec<(String, String)> = [(0u32, t("Never").to_string()), (10, "10 s".into()), (20, "20 s".into()), (30, "30 s".into()), (60, "1 min".into()), (120, "2 min".into()), (300, "5 min".into())].into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    g.add(&choice_row(w.widget(), t("Clear clipboard"), Some("edit-paste-symbolic"), clip_opts, &p.clipboard_clear.to_string(), |v| {
        let n = v.parse().unwrap_or(30);
        prefs::update(|p| p.clipboard_clear = n);
    }));
    g
}

fn vault_group(w: &Window, p: &prefs::Prefs) -> adw::PreferencesGroup {
    let g = group(Some(t("Vault")), None);
    let w2 = w.clone();
    g.add(&switch_row(t("Show website icons"), Some(t("Loads each website's icon from your server's icon service (it learns which websites are in your vault)")), Some("web-browser-symbolic"), p.show_icons, move |on| {
        prefs::update(|p| p.show_icons = on);
        w2.changed(Changed::Prefs);
    }));
    let w2 = w.clone();
    g.add(&switch_row(t("Verification codes in the vault"), Some(t("A list of every login's current code")), Some("preferences-system-time-symbolic"), p.show_totp_in_list, move |on| {
        prefs::update(|p| p.show_totp_in_list = on);
        w2.changed(Changed::Prefs);
    }));
    g.add(&switch_row(t("Copy the code after the password"), Some(t("A few seconds after you copy a password, its verification code is copied")), Some("edit-copy-symbolic"), p.copy_totp_after_password, |on| {
        prefs::update(|p| p.copy_totp_after_password = on);
    }));
    let opts = vec![("".to_string(), t("Base domain").to_string()), ("1".into(), t("Host").into()), ("2".into(), t("Starts with").into()), ("3".into(), t("Exact").into()), ("4".into(), t("Regular expression").into()), ("5".into(), t("Never").into())];
    g.add(&choice_row(w.widget(), t("Default URI match detection"), Some("insert-link-symbolic"), opts, &p.default_match.map(|m| m.to_string()).unwrap_or_default(), |v| {
        let m = v.parse().ok();
        prefs::update(|p| p.default_match = m);
    }));
    g.add(&switch_row(t("Sync when unlocking"), None, Some("view-refresh-symbolic"), p.sync_on_unlock, |on| {
        prefs::update(|p| p.sync_on_unlock = on);
    }));
    g
}

fn appearance_group(w: &Window, p: &prefs::Prefs) -> adw::PreferencesGroup {
    let g = group(Some(t("Appearance")), None);
    g.add(&choice_row(w.widget(), t("Theme"), Some("weather-clear-symbolic"), vec![("system".into(), t("System").into()), ("light".into(), t("Light").into()), ("dark".into(), t("Dark").into()), ("black".into(), t("Black").into())], &p.theme, |v| {
        let v = v.to_string();
        prefs::update(|p| p.theme = v.clone());
        crate::theme::apply(&v);
    }));
    g.add(&switch_row(t("Colour from wallpaper"), Some(t("Use your phone's accent colour instead of VaultCtrl's own")), Some("preferences-color-symbolic"), p.system_accent, |on| {
        let p = prefs::update(|p| p.system_accent = on);
        crate::theme::set_options(p.system_accent, p.reduce_transparency);
    }));
    g.add(&switch_row(t("Reduce transparency"), Some(t("A solid tab bar instead of a see-through one")), Some("view-reveal-symbolic"), p.reduce_transparency, |on| {
        let p = prefs::update(|p| p.reduce_transparency = on);
        crate::theme::set_options(p.system_accent, p.reduce_transparency);
    }));
    g
}

fn backup_group(w: &Window) -> adw::PreferencesGroup {
    let g = group(Some(t("Settings backup")), Some(t("Only VaultCtrl's settings, never your vault or your account.")));
    let w2 = w.clone();
    g.add(&action_row(t("Back up settings"), Some(t("Save the settings as a JSON file")), Some("document-save-symbolic"), move || {
        lock_ui::expect_return();
        let d = gtk::FileDialog::builder().title(t("Back up settings")).initial_name("vaultctrl-settings.json").modal(true).build();
        let w3 = w2.clone();
        d.save(Some(w2.widget()), gio::Cancellable::NONE, move |r| {
            let Some(path) = r.ok().and_then(|f| f.path()) else { return };
            match crate::data::save_as::write(&path, prefs::export().as_bytes()) {
                // (Only settings: also written when the vault locked meanwhile.)
                Ok(()) => w3.tell(t("Settings saved")),
                Err(e) => w3.tell(&crate::plain::cause(&e.to_string())),
            }
        });
    }));
    let w2 = w.clone();
    g.add(&action_row(t("Restore settings"), Some(t("From a VaultCtrl settings backup")), Some("document-open-symbolic"), move || {
        lock_ui::expect_return();
        let d = gtk::FileDialog::builder().title(t("Restore settings")).modal(true).build();
        let w3 = w2.clone();
        d.open(Some(w2.widget()), gio::Cancellable::NONE, move |r| {
            let Some(path) = r.ok().and_then(|f| f.path()) else { return };
            match std::fs::read_to_string(&path).map_err(anyhow::Error::from).and_then(|s| prefs::read_backup(&s)) {
                Ok(file) => ask_restore(&w3, file),
                Err(e) => w3.toast(&crate::plain::cause(&e.to_string())),
            }
        });
    }));
    g
}

/// The question for a backup at `path`, without the file chooser (tests on the phone).
#[cfg(feature = "testhooks")]
pub fn restore_file(w: &Window, path: &str) {
    match std::fs::read_to_string(path).map_err(anyhow::Error::from).and_then(|s| prefs::read_backup(&s)) {
        Ok(v) => ask_restore(w, v),
        Err(e) => w.toast(&crate::i18n::err(&e)),
    }
}

/// Asks before a settings backup is used.
fn ask_restore(w: &Window, file: serde_json::Value) {
    let w2 = w.clone();
    let body = t("This replaces your vault, generator and appearance settings. Security settings can only get stricter: the file can make the vault timeout or clearing the clipboard sooner and turn extra protection on, never the other way round. Your account, PIN and fingerprint unlock don't change.");
    confirm(w.widget(), t("Restore these settings?"), Some(body), t("Restore"), false, move || {
        let before = prefs::load().vault_timeout;
        let p = prefs::restore(&file);
        // No longer "never": the copy of the key for that goes.
        if before == -2 && p.vault_timeout != -2 {
            crate::data::keys::delete(crate::data::keys::AUTO);
            store::update_unlock(|u| u.auto_wrapped.clear());
        }
        crate::theme::apply(&p.theme);
        crate::theme::set_options(p.system_accent, p.reduce_transparency);
        w2.toast(t("Settings restored"));
        w2.show_vault();
    });
}

const SCHEME: &str = "x-scheme-handler/bitwarden";

fn is_default_handler() -> bool {
    gio::AppInfo::default_for_type(SCHEME, false).and_then(|a| a.id()).is_some_and(|id| id.starts_with("com.vknxworks.VaultCtrl"))
}

fn phosh_group(w: &Window) -> adw::PreferencesGroup {
    let g = group(Some(t("On this phone")), Some(t("Phosh has no autofill for other apps. Use Quick search: find an item, copy its username, password or code, and paste.")));
    g.add(&row(Some("system-search-symbolic"), t("Quick search"), Some(t("Long-press VaultCtrl in the app grid, or run: vaultctrl --quick"))));
    // bitwarden:// links bring Duo's answer back from the browser (as with the Bitwarden desktop app).
    let r = row(Some("insert-link-symbolic"), t("Open bitwarden:// links"), Some(if is_default_handler() { t("VaultCtrl opens them (Duo two-step login hands back to it)") } else { t("Needed for Duo two-step login") }));
    if !is_default_handler() {
        // (Two lines when there is no room for one: large text.)
        // (From the start: also before this tab is opened it would make the others wider than the screen.)
        let words = gtk::Label::builder().label(t("Use VaultCtrl")).justify(gtk::Justification::Center).wrap(true).wrap_mode(gtk::pango::WrapMode::Word).natural_wrap_mode(gtk::NaturalWrapMode::None).build();
        let b = gtk::Button::builder().child(&words).css_classes(["pill-button"]).valign(gtk::Align::Center).build();
        let (w2, r2) = (w.clone(), r.clone());
        b.connect_clicked(move |b| {
            let id = format!("{}.desktop", "com.vknxworks.VaultCtrl");
            match gio::AppInfo::all().into_iter().find(|a| a.id().is_some_and(|x| x == id)) {
                Some(app) if app.set_as_default_for_type(SCHEME).is_ok() => {
                    b.set_visible(false);
                    r2.set_subtitle(t("VaultCtrl opens them (Duo two-step login hands back to it)"));
                }
                _ => w2.toast(t("Install VaultCtrl with its install.sh first")),
            }
        });
        crate::ui::widgets::add_end(&r, &b);
    }
    g.add(&r);
    g
}

fn about_group() -> adw::PreferencesGroup {
    let g = group(Some(t("About")), Some(t("VaultCtrl isn't made by or affiliated with Bitwarden Inc. or the Vaultwarden project. It speaks the Bitwarden client protocol.")));
    g.add(&row(Some("help-about-symbolic"), t("Version"), Some(env!("CARGO_PKG_VERSION"))));
    g.add(&row(Some("x-office-document-symbolic"), t("Licence"), Some("GPL-3.0")));
    g
}

pub fn view(w: &Window) -> gtk::ScrolledWindow {
    let (sw, col) = page_column();
    let title = crate::ui::widgets::page_title(t("Settings"), None);
    title.set_margin_start(4);
    title.set_margin_top(4);
    title.set_margin_bottom(4);
    col.append(&title);
    let p = prefs::load();
    for g in [account_group(w), security_group(w, &p), vault_group(w, &p), appearance_group(w, &p), backup_group(w), phosh_group(w), about_group()] {
        g.set_margin_top(14);
        col.append(&g);
    }
    sw
}

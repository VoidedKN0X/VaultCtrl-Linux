// SPDX-License-Identifier: GPL-3.0-only
//! Quick search: Phosh has no autofill service for other apps, so this small window is the shortcut
//! instead. Type a few letters (the name, username or website), then copy the username, password or
//! verification code and paste it where you are. Opened with `vaultctrl --quick`, the "Quick search"
//! action of VaultCtrl's launcher, Ctrl+K, or from You. When the vault is locked it unlocks first.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use crate::i18n::{n_, t};
use crate::ui::vault::{copy_secret, kind_icon};
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};
use vaultcore::bw::model::{self, Item};
use vaultcore::bw::totp::Totp;

struct Quick {
    win: adw::Window,
    toasts: adw::ToastOverlay,
    holder: gtk::Box,
}

thread_local! {
    static QUICK: RefCell<Option<Rc<Quick>>> = const { RefCell::new(None) };
}

fn current() -> Option<Rc<Quick>> {
    QUICK.with(|q| q.borrow().clone())
}

/// Shows a toast in the quick window when it's the one in front.
pub fn toast(text: &str) -> bool {
    match current() {
        Some(q) if q.win.is_active() => {
            let t = adw::Toast::new(&gtk::glib::markup_escape_text(text));
            t.set_timeout(2);
            q.toasts.add_toast(t);
            true
        }
        _ => false,
    }
}

pub fn on_lock() {
    if let (Some(q), Some(w)) = (current(), Window::current()) {
        fill(&q, &w);
    }
}

pub fn on_unlock() {
    if let (Some(q), Some(w)) = (current(), Window::current()) {
        fill(&q, &w);
    }
}

fn button(icon_name: &str, tip: &str) -> gtk::Button {
    gtk::Button::builder().icon_name(icon_name).tooltip_text(tip).css_classes(["quick-copy"]).valign(gtk::Align::Center).build()
}

/// A result: the item's tile, name and subtitle, then big buttons for what can be copied.
fn result_row(w: &Window, it: &Item) -> gtk::ListBoxRow {
    let head = hbox(12);
    let tile_img = tile(kind_icon(it.kind));
    head.append(&tile_img);
    let names = vbox(2);
    names.set_valign(gtk::Align::Center);
    names.append(&gtk::Label::builder().label(if it.name.is_empty() { t("(no name)") } else { &it.name }).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["quick-name"]).build());
    let sub = it.subtitle();
    if !sub.is_empty() {
        names.append(&gtk::Label::builder().label(&sub).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["dim-label", "caption"]).build());
    }
    head.append(&names);
    let buttons = hbox(6);
    buttons.set_halign(gtk::Align::End);
    let add = |icon_name: &str, tip: &'static str, value: String, msg: &'static str| {
        let b = button(icon_name, tip);
        let (w2, it2) = (w.clone(), it.clone());
        b.connect_clicked(move |_| copy_secret(&w2, &it2, value.clone(), msg));
        buttons.append(&b);
    };
    match it.kind {
        model::LOGIN => {
            if !it.login.username.is_empty() {
                add("avatar-default-symbolic", t("Copy username"), it.login.username.clone(), n_("Username copied"));
            }
            if !it.login.password.is_empty() {
                add("dialog-password-symbolic", t("Copy password"), it.login.password.clone(), n_("Password copied"));
            }
            if Totp::parse(&it.login.totp).is_some() {
                let b = button("preferences-system-time-symbolic", t("Copy verification code"));
                let (w2, it2) = (w.clone(), it.clone());
                b.connect_clicked(move |_| {
                    if let Some(tp) = Totp::parse(&it2.login.totp) {
                        copy_secret(&w2, &it2, tp.code().0, n_("Verification code copied"));
                    }
                });
                buttons.append(&b);
            }
        }
        model::CARD => {
            if !it.card.number.is_empty() {
                add(kind_icon(model::CARD), t("Copy number"), it.card.number.clone(), n_("Number copied"));
            }
            if !it.card.code.is_empty() {
                add("changes-prevent-symbolic", t("Copy security code"), it.card.code.clone(), n_("Security code copied"));
            }
        }
        _ => {}
    }
    let b = vbox(10);
    b.set_margin_top(12);
    b.set_margin_bottom(12);
    b.set_margin_start(14);
    b.set_margin_end(14);
    b.append(&head);
    b.append(&buttons);
    gtk::ListBoxRow::builder().activatable(false).child(&b).build()
}

fn fill(q: &Rc<Quick>, w: &Window) {
    // What was shown before goes for good (its handlers hold it: release it, or it stays in memory).
    while let Some(c) = q.holder.first_child() {
        q.holder.remove(&c);
        crate::ui::release::removed(&c);
    }
    if !w.unlocked() {
        let has_account = w.session().is_some();
        if has_account {
            q.holder.append(&crate::ui::lock::unlock_view(w, true));
        } else {
            q.holder.append(&message_view("avatar-default-symbolic", t("Not logged in"), Some(t("Open VaultCtrl and log in first."))));
        }
        return;
    }
    let search = gtk::SearchEntry::builder().placeholder_text(t("Name, username or website")).build();
    crate::ui::hint::fits(&search);
    search.add_css_class("card");
    search.set_margin_start(20);
    search.set_margin_end(20);
    search.set_margin_top(8);
    q.holder.append(&search);
    let results = vbox(0);
    let sw = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&results).build();
    q.holder.append(&sw);
    let render: Rc<dyn Fn()> = {
        let (w, results, search) = (w.clone(), results.clone(), search.clone());
        Rc::new(move || {
            clear(&results);
            let v = w.vault();
            let q = search.text().to_string();
            let mut found: Vec<&Item> = v.items.iter().filter(|i| i.deleted.is_none() && matches!(i.kind, model::LOGIN | model::CARD) && i.matches(&q)).collect();
            if q.trim().is_empty() {
                // Favourites first while nothing is typed.
                found.sort_by_key(|i| !i.favorite);
            }
            if found.is_empty() {
                results.append(&message_view("edit-find-symbolic", t("No matches"), None));
                return;
            }
            let lb = list();
            lb.set_margin_start(20);
            lb.set_margin_end(20);
            lb.set_margin_top(12);
            lb.set_margin_bottom(20);
            for it in found.iter().take(40) {
                lb.append(&result_row(&w, it));
            }
            results.append(&lb);
        })
    };
    {
        let r = render.clone();
        search.connect_search_changed(move |_| r());
    }
    {
        // Escape goes to the search field first, which only says so.
        let win = q.win.downgrade();
        search.connect_stop_search(move |_| {
            if let Some(w) = win.upgrade() {
                w.close();
            }
        });
    }
    render();
    let weak = results.downgrade();
    w.subscribe(&results, move |c| {
        if weak.upgrade().is_none() {
            return false;
        }
        if *c == Changed::Vault {
            render();
        }
        true
    });
    glib::idle_add_local_once(move || {
        search.grab_focus();
    });
}

pub fn open(w: &Window) {
    if let Some(q) = current() {
        q.win.present();
        return;
    }
    // (Quick search has its own unlock: the lock over the main window leaves it alone.)
    let win = crate::ui::cover::own(|| adw::Window::builder().title(t("Quick search")).default_width(400).default_height(640).width_request(360).height_request(120).application(w.app()).build());
    let toasts = adw::ToastOverlay::new();
    let tv = adw::ToolbarView::new();
    let hb = adw::HeaderBar::builder().show_title(false).css_classes(["home-top"]).build();
    hb.pack_start(&gtk::Label::builder().label(t("Quick search")).css_classes(["wordmark"]).build());
    tv.add_top_bar(&hb);
    let holder = vbox(0);
    tv.set_content(Some(&holder));
    toasts.set_child(Some(&tv));
    win.set_content(Some(&toasts));
    let q = Rc::new(Quick { win: win.clone(), toasts, holder });
    QUICK.with(|x| x.replace(Some(q.clone())));
    let esc = gtk::EventControllerKey::new();
    let main = w.clone();
    let esc_weak = esc.downgrade();
    win.connect_close_request(move |w| {
        QUICK.with(|x| x.replace(None));
        // The window goes with everything in it: its own handlers hold it (Escape, the search, the
        // results), so release them once it's closed, or every quick search (and its renderer)
        // stays in memory.
        let (w, esc) = (w.downgrade(), esc_weak.clone());
        glib::idle_add_local_once(move || {
            if let Some(w) = w.upgrade() {
                if let Some(c) = w.content() {
                    crate::ui::release::release(&c);
                }
                // The Escape handler holds the window itself.
                if let Some(c) = esc.upgrade() {
                    w.remove_controller(&c);
                }
            }
        });
        // Opened on its own (vaultctrl --quick): don't leave a hidden main window running.
        if !main.widget().is_visible() {
            main.widget().close();
        }
        glib::Propagation::Proceed
    });
    win.connect_is_active_notify(|_| crate::ui::lock::activity_changed());
    {
        let win = win.clone();
        esc.connect_key_pressed(move |_, k, _, _| {
            if k == gtk::gdk::Key::Escape {
                win.close();
                return glib::Propagation::Stop;
            }
            glib::Propagation::Proceed
        });
    }
    win.add_controller(esc);
    fill(&q, w);
    win.present();
}

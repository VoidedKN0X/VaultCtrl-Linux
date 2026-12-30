// SPDX-License-Identifier: GPL-3.0-only
//! The server says the vault is empty while the phone still had items (they are kept aside, bw/session.rs): look at
//! them, or take the server's vault. The copy is only read; its decrypted items live in its pages, which go at a lock.

use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use crate::data::{prefs, store};
use crate::i18n::{f, t};
use crate::rt;
use crate::ui::vault::item_list;
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};
use vaultcore::bw::model::{Item, Vault};

/// On top of the list as long as there is a saved copy.
pub fn line(w: &Window) -> Option<gtk::ListBox> {
    if !store::has_copy() {
        return None;
    }
    let lb = list();
    lb.set_margin_top(14);
    let w2 = w.clone();
    lb.append(&nav_row(t("Your server says this vault is empty"), Some(t("Saved copy, read only")), Some("dialog-warning-symbolic"), move || w2.push(&page(&w2))));
    Some(lb)
}

fn page(w: &Window) -> adw::NavigationPage {
    let (sw, col) = page_column();
    let date = store::copy_date().unwrap_or(0);
    col.append(&if date > 0 {
        label(&f("VaultCtrl still has the items from the last sync ({date}). If you didn't empty the vault yourself, the server may have lost its data.", &[("date", &when(date))]), &[])
    } else {
        label(t("There is a saved copy from the last sync, and it can't be opened now."), &[])
    });
    if prefs::load().timeout_action == "logout" {
        let l = label(t("As long as this copy is here, the vault timeout doesn't log out. It locks, and then asks for your master password."), &["dim-label"]);
        l.set_margin_top(8);
        col.append(&l);
    }
    let lb = list();
    lb.set_margin_top(16);
    if date > 0 {
        let w2 = w.clone();
        lb.append(&nav_row(t("Show the saved copy"), None, Some("view-list-symbolic"), move || show(&w2)));
    }
    let w2 = w.clone();
    let take = action_row(t("Use the server's vault"), None, Some("user-trash-symbolic"), move || {
        let w3 = w2.clone();
        confirm(w2.widget(), t("Use the server's vault"), Some(t("Delete the saved copy? It may be the last one.")), t("Delete"), true, move || {
            if !store::drop_copy() {
                store::not_saved();
            }
            w3.changed(Changed::Vault);
        });
    });
    take.add_css_class("error");
    lb.append(&take);
    col.append(&lb);
    // Taken, or everything came back from the server.
    let (weak, w2) = (col.downgrade(), w.clone());
    w.subscribe(&col, move |c| {
        let Some(col) = weak.upgrade() else { return false };
        if *c == Changed::Vault && !store::has_copy() && col.root().is_some() && w2.unlocked() {
            let w3 = w2.clone();
            glib::idle_add_local_once(move || {
                if w3.nav().visible_page().and_then(|p| p.tag()).as_deref() == Some("copy") {
                    w3.pop();
                }
            });
        }
        true
    });
    sub_page(t("Your server says this vault is empty"), "copy", &sw, &[])
}

/// With the key in use now; else its own master password is asked.
fn show(w: &Window) {
    let Some(s) = w.session() else { return };
    let w = w.clone();
    rt::spawn_local(async move {
        let r = rt::run(async move { tokio::task::spawn_blocking(move || s.copied_vault(None)).await.unwrap_or_else(|e| Err(e.into())) }).await;
        if !w.unlocked() || w.nav().visible_page().and_then(|p| p.tag()).as_deref() != Some("copy") {
            return;
        }
        match r {
            Ok(Some(v)) => w.push(&items_page(&w, v)),
            Ok(None) => {
                let w2 = w.clone();
                crate::ui::lock::open_copy(&w, move |v| w2.push(&items_page(&w2, v)));
            }
            Err(e) => w.toast(&crate::i18n::err(&e)),
        }
    });
}

/// Everything in the copy, what was in the trash last.
fn items_page(w: &Window, mut v: Vault) -> adw::NavigationPage {
    v.items.sort_by_key(|i| i.deleted.is_some());
    let v = Rc::new(v);
    let (sw, col) = page_column();
    let search = gtk::SearchEntry::builder().placeholder_text(t("Search")).build();
    crate::ui::hint::fits(&search);
    search.add_css_class("card");
    search.set_margin_top(4);
    col.append(&search);
    let holder = vbox(0);
    holder.set_margin_top(14);
    col.append(&holder);
    let w = w.clone();
    let render = move |q: &str| {
        clear(&holder);
        let items: Vec<&Item> = v.items.iter().filter(|i| i.matches(q)).collect();
        if items.is_empty() {
            holder.append(&message_view("edit-find-symbolic", t("No matches"), None));
        } else {
            holder.append(&item_list(&w, &items, Some(&v)));
        }
    };
    render("");
    search.connect_search_changed(move |s| render(&s.text()));
    sub_page(t("Saved copy, read only"), "copylist", &sw, &[])
}

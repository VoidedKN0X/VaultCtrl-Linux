// SPDX-License-Identifier: GPL-3.0-only
//! The Vault tab, laid out like the Bitwarden mobile app: search on top; then favourites, the item
//! types, verification codes, folders, collections and the trash, each opening its list. Items have
//! a copy button for their username, password, code or card number.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use adw::prelude::*;
use gtk::{gdk, glib};

use crate::data::prefs;
use crate::i18n::{f, n_, plural, t};
use crate::rt;
use crate::ui::clip;
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};
use vaultcore::bw::model::{self, Item, Vault};
use vaultcore::bw::totp::{self, Totp};

pub fn kind_name(kind: u8) -> &'static str {
    match kind {
        model::LOGIN => t("Login"),
        model::CARD => t("Card"),
        model::IDENTITY => t("Identity"),
        model::NOTE => t("Secure note"),
        model::SSH_KEY => t("SSH key"),
        model::BANK_ACCOUNT => t("Bank account"),
        model::DRIVERS_LICENSE => t("Driver's licence"),
        model::PASSPORT => t("Passport"),
        _ => t("Item"),
    }
}

pub fn kind_plural(kind: u8) -> &'static str {
    match kind {
        model::LOGIN => t("Logins"),
        model::CARD => t("Cards"),
        model::IDENTITY => t("Identities"),
        model::NOTE => t("Secure notes"),
        model::SSH_KEY => t("SSH keys"),
        model::BANK_ACCOUNT => t("Bank accounts"),
        model::DRIVERS_LICENSE => t("Driver's licences"),
        model::PASSPORT => t("Passports"),
        _ => t("Other items"),
    }
}

pub fn kind_icon(kind: u8) -> &'static str {
    match kind {
        model::LOGIN => "dialog-password-symbolic",
        model::CARD => "vaultctrl-card-symbolic",
        model::IDENTITY => "user-info-symbolic",
        model::NOTE => "text-x-generic-symbolic",
        model::SSH_KEY => "vaultctrl-key-symbolic",
        model::BANK_ACCOUNT => "x-office-address-book-symbolic",
        _ => "x-office-document-symbolic",
    }
}

// ---------------------------------------------------------------------------------------- website icons

thread_local! {
    static ICONS: RefCell<HashMap<String, Option<gdk::Texture>>> = RefCell::new(HashMap::new());
    static WAITING: RefCell<HashMap<String, Vec<glib::WeakRef<gtk::Image>>>> = RefCell::new(HashMap::new());
}

/// The website's icon from the server's icon service (only with "Show website icons" on).
fn website_icon(w: &Window, host: &str, img: &gtk::Image) {
    if let Some(cached) = ICONS.with(|c| c.borrow().get(host).cloned()) {
        if let Some(tex) = cached {
            img.set_paintable(Some(&tex));
        }
        return;
    }
    let first = WAITING.with(|wt| {
        let mut m = wt.borrow_mut();
        let list = m.entry(host.to_string()).or_default();
        list.push(img.downgrade());
        list.len() == 1
    });
    if !first {
        return;
    }
    let Some(s) = w.session() else { return };
    let host = host.to_string();
    rt::spawn_local(async move {
        let h2 = host.clone();
        let bytes = rt::run(async move { s.api.icon(&h2).await }).await.ok();
        let tex = bytes.filter(|b| crate::picsize::sent_opens(b)).and_then(|b| gdk::Texture::from_bytes(&glib::Bytes::from_owned(b)).ok());
        ICONS.with(|c| c.borrow_mut().insert(host.clone(), tex.clone()));
        for wr in WAITING.with(|wt| wt.borrow_mut().remove(&host)).unwrap_or_default() {
            if let (Some(i), Some(t)) = (wr.upgrade(), tex.as_ref()) {
                i.set_paintable(Some(t));
            }
        }
    });
}

fn item_tile(w: &Window, it: &Item) -> gtk::Image {
    let img = tile(kind_icon(it.kind));
    if it.kind == model::LOGIN && prefs::load().show_icons {
        if let Some(h) = it.host() {
            website_icon(w, &h, &img);
        }
    }
    img
}

// ---------------------------------------------------------------------------------------- copying

/// Copies a secret of `it`, asking for the master password first when the item wants that.
pub fn copy_secret(w: &Window, it: &Item, text: String, msg: &'static str) {
    if !it.view_password && msg == "Password copied" {
        w.toast(t("This collection hides passwords"));
        return;
    }
    let after_password = msg == "Password copied" && prefs::load().copy_totp_after_password && !it.login.totp.is_empty();
    let totp = it.login.totp.clone();
    let go = move || {
        clip::copy(&text, true, t(msg));
        if after_password {
            // The code follows a moment later, for pasting into the next field.
            let totp = totp.clone();
            glib::timeout_add_seconds_local_once(8, move || {
                if let Some(tp) = Totp::parse(&totp) {
                    clip::copy(&tp.code().0, true, t("Verification code copied"));
                }
            });
        }
    };
    if it.reprompt && msg != "Username copied" {
        crate::ui::lock::reprompt(w, go);
    } else {
        go();
    }
}

/// The copy menu of an item (the Bitwarden apps' "…" on each row).
pub fn copy_menu(w: &Window, it: &Item, anchor: &impl IsA<gtk::Widget>) {
    let mut items: Vec<Option<MenuItem>> = vec![];
    let add = |items: &mut Vec<Option<MenuItem>>, label: &'static str, value: &str, secret: bool, msg: &'static str, it: &Item| {
        if value.is_empty() {
            return;
        }
        let (w, it, v) = (w.clone(), it.clone(), value.to_string());
        items.push(Some(item("edit-copy-symbolic", label, move || {
            if secret {
                copy_secret(&w, &it, v.clone(), msg);
            } else {
                clip::copy(&v, false, t(msg));
            }
        })));
    };
    match it.kind {
        model::LOGIN => {
            add(&mut items, t("Copy username"), &it.login.username, false, n_("Username copied"), it);
            add(&mut items, t("Copy password"), &it.login.password, true, n_("Password copied"), it);
            if let Some(tp) = Totp::parse(&it.login.totp) {
                let (w, it2) = (w.clone(), it.clone());
                items.push(Some(item("preferences-system-time-symbolic", t("Copy verification code"), move || copy_secret(&w, &it2, tp.code().0, n_("Verification code copied")))));
            }
            if let Some(u) = it.login.uris.iter().find(|u| !u.uri.is_empty()) {
                let (w, uri) = (w.clone(), u.uri.clone());
                items.push(Some(item("web-browser-symbolic", t("Open website"), move || open_uri(w.widget(), &launchable(&uri)))));
            }
        }
        model::CARD => {
            add(&mut items, t("Copy number"), &it.card.number, true, n_("Number copied"), it);
            add(&mut items, t("Copy security code"), &it.card.code, true, n_("Security code copied"), it);
        }
        model::IDENTITY => {
            add(&mut items, t("Copy name"), &it.identity.full_name(), false, n_("Name copied"), it);
            add(&mut items, t("Copy e-mail"), &it.identity.email, false, n_("E-mail copied"), it);
            add(&mut items, t("Copy phone"), &it.identity.phone, false, n_("Phone copied"), it);
        }
        model::NOTE => add(&mut items, t("Copy note"), &it.notes, true, n_("Note copied"), it),
        model::SSH_KEY => {
            add(&mut items, t("Copy public key"), &it.ssh.public_key, false, n_("Public key copied"), it);
            add(&mut items, t("Copy private key"), &it.ssh.private_key, true, n_("Private key copied"), it);
        }
        _ => {}
    }
    if items.is_empty() {
        let (w, id) = (w.clone(), it.id.clone());
        items.push(Some(item("document-open-symbolic", t("Open"), move || crate::ui::item::open(&w, &id))));
    }
    popup_menu(anchor, items);
}

/// A URI made openable: "example.org" gets "https://".
pub fn launchable(uri: &str) -> String {
    let u = uri.trim();
    if u.contains("://") { u.to_string() } else { format!("https://{u}") }
}

/// One item in a list: tile, name, subtitle, the copy button.
pub fn item_row(w: &Window, it: &Item) -> adw::ActionRow {
    row_of(w, it, None)
}

/// `copy`: the saved copy it is in (ui/copy.rs).
fn row_of(w: &Window, it: &Item, copy: Option<&Rc<Vault>>) -> adw::ActionRow {
    let r = adw::ActionRow::builder().title(glib_escape(if it.name.is_empty() { t("(no name)") } else { &it.name })).activatable(true).build();
    r.set_title_lines(1);
    r.set_subtitle_lines(1);
    let sub = it.subtitle();
    if !sub.is_empty() {
        r.set_subtitle(&glib_escape(&sub));
    }
    r.add_prefix(&item_tile(w, it));
    let marks = hbox(4);
    if it.org_id.is_some() {
        marks.append(&icon("system-users-symbolic", 14, &["dim-label"]));
    }
    if !it.attachments.is_empty() {
        marks.append(&icon("mail-attachment-symbolic", 14, &["dim-label"]));
    }
    if it.broken {
        marks.append(&icon("dialog-warning-symbolic", 14, &["warning"]));
    }
    r.add_suffix(&marks);
    if it.deleted.is_none() && copy.is_none() {
        let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
        let (w2, it2) = (w.clone(), it.clone());
        copy.connect_clicked(move |b| copy_menu(&w2, &it2, b));
        r.add_suffix(&copy);
    }
    let (w2, id, copy) = (w.clone(), it.id.clone(), copy.cloned());
    r.connect_activated(move |_| match &copy {
        Some(v) => crate::ui::item::open_copied(&w2, v, &id),
        None => crate::ui::item::open(&w2, &id),
    });
    r
}

const MAX_SHOWN: usize = 300;

/// Rows for `items` in a card; a note when there are more than shown.
pub fn item_list(w: &Window, items: &[&Item], copy: Option<&Rc<Vault>>) -> gtk::Box {
    let b = vbox(8);
    let lb = list();
    for it in items.iter().take(MAX_SHOWN) {
        lb.append(&row_of(w, it, copy));
    }
    b.append(&lb);
    if items.len() > MAX_SHOWN {
        b.append(&label(&f("Showing {shown} of {total}. Search to find the others.", &[("shown", &MAX_SHOWN), ("total", &items.len())]), &["caption", "dim-label"]));
    }
    b
}

// ---------------------------------------------------------------------------------------- filters

#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    All,
    Kind(u8),
    Folder(Option<String>),
    Collection(String),
    Trash,
}

impl Filter {
    pub fn matches(&self, it: &Item) -> bool {
        match self {
            Filter::Trash => it.deleted.is_some(),
            _ if it.deleted.is_some() => false,
            Filter::All => true,
            Filter::Kind(k) => it.kind == *k,
            Filter::Folder(f) => it.folder_id.as_deref().filter(|x| !x.is_empty()) == f.as_deref() && (f.is_some() || it.org_id.is_none()),
            Filter::Collection(c) => it.collection_ids.iter().any(|x| x == c),
        }
    }
}

/// A list of items: one type, a folder, a collection, favourites or the trash, with its own search.
pub fn list_page(w: &Window, title: &str, filter: Filter) -> adw::NavigationPage {
    let (sw, col) = page_column();
    let search = gtk::SearchEntry::builder().placeholder_text(t("Search")).build();
    crate::ui::hint::fits(&search);
    search.add_css_class("card");
    search.set_margin_top(4);
    col.append(&search);
    let holder = vbox(0);
    holder.set_margin_top(14);
    col.append(&holder);
    let render: Rc<dyn Fn()> = {
        let (w, holder, search, filter) = (w.clone(), holder.clone(), search.clone(), filter.clone());
        Rc::new(move || {
            clear(&holder);
            let v = w.vault();
            let q = search.text().to_string();
            let items: Vec<&Item> = v.items.iter().filter(|i| filter.matches(i) && i.matches(&q)).collect();
            if items.is_empty() {
                holder.append(&message_view(if filter == Filter::Trash { "user-trash-symbolic" } else { "edit-find-symbolic" }, if q.is_empty() { t("Nothing here") } else { t("No matches") }, None));
                return;
            }
            if filter == Filter::Trash {
                holder.append(&label(t("Items in the trash are deleted for good after 30 days."), &["caption", "dim-label"]));
            }
            holder.append(&item_list(&w, &items, None));
        })
    };
    {
        let r = render.clone();
        search.connect_search_changed(move |_| r());
    }
    render();
    let weak = holder.downgrade();
    let r = render.clone();
    w.subscribe(&holder, move |c| {
        if weak.upgrade().is_none() {
            return false;
        }
        if *c == Changed::Vault {
            r();
        }
        true
    });
    let add = square("list-add-symbolic", t("New item"));
    {
        let (w, filter) = (w.clone(), filter.clone());
        add.connect_clicked(move |_| {
            let mut it = Item::new(if let Filter::Kind(k) = filter { k } else { model::LOGIN });
            match &filter {
                Filter::Folder(Some(f)) => it.folder_id = Some(f.clone()),
                _ => {}
            }
            let coll = if let Filter::Collection(c) = &filter { Some(c.clone()) } else { None };
            crate::ui::edit::open_new(&w, it, coll);
        });
    }
    let actions: Vec<&gtk::Widget> = if filter == Filter::Trash { vec![] } else { vec![add.upcast_ref()] };
    sub_page(title, "list", &sw, &actions)
}

// ---------------------------------------------------------------------------------------- verification codes

/// A code with its countdown ring.
pub fn totp_widget(totp: &Totp) -> (gtk::Box, Rc<dyn Fn()>) {
    let b = hbox(10);
    let code = gtk::Label::builder().css_classes(["totp-code"]).build();
    let ring = gtk::DrawingArea::builder().content_width(26).content_height(26).valign(gtk::Align::Center).build();
    let left = gtk::Label::builder().css_classes(["totp-left"]).build();
    let ov = gtk::Overlay::new();
    ov.set_child(Some(&ring));
    ov.add_overlay(&left);
    b.append(&code);
    b.append(&ov);
    let period = totp.period as f64;
    let frac = Rc::new(std::cell::Cell::new(1.0f64));
    {
        let frac = frac.clone();
        ring.set_draw_func(move |_, cr, wdt, hgt| {
            let p = crate::theme::palette();
            let (cx, cy, r) = (wdt as f64 / 2.0, hgt as f64 / 2.0, wdt.min(hgt) as f64 / 2.0 - 2.0);
            cr.set_line_width(3.0);
            cr.set_source_rgb(p.ring_track.0 as f64, p.ring_track.1 as f64, p.ring_track.2 as f64);
            cr.arc(cx, cy, r, 0.0, std::f64::consts::TAU);
            let _ = cr.stroke();
            let low = frac.get() < 0.2;
            if low {
                cr.set_source_rgb(0.98, 0.44, 0.52);
            } else {
                cr.set_source_rgb(p.accent.0 as f64, p.accent.1 as f64, p.accent.2 as f64);
            }
            let start = -std::f64::consts::FRAC_PI_2;
            cr.arc(cx, cy, r, start, start + std::f64::consts::TAU * frac.get());
            let _ = cr.stroke();
        });
    }
    let secret = Totp { secret: totp.secret.clone(), algorithm: totp.algorithm, digits: totp.digits, period: totp.period, steam: totp.steam, issuer: String::new(), account: String::new() };
    let update: Rc<dyn Fn()> = Rc::new(move || {
        let (c, l) = secret.code();
        code.set_label(&totp::spaced(&c));
        left.set_label(&l.to_string());
        frac.set(l as f64 / period);
        ring.queue_draw();
    });
    update();
    let u = update.clone();
    let weak = b.downgrade();
    glib::timeout_add_seconds_local(1, move || {
        if weak.upgrade().is_none() {
            return glib::ControlFlow::Break;
        }
        u();
        glib::ControlFlow::Continue
    });
    (b, update)
}

pub fn codes_page(w: &Window) -> adw::NavigationPage {
    let (sw, col) = page_column();
    let search = gtk::SearchEntry::builder().placeholder_text(t("Search")).build();
    crate::ui::hint::fits(&search);
    search.add_css_class("card");
    col.append(&search);
    let holder = vbox(0);
    holder.set_margin_top(14);
    col.append(&holder);
    let render: Rc<dyn Fn()> = {
        let (w, holder, search) = (w.clone(), holder.clone(), search.clone());
        Rc::new(move || {
            clear(&holder);
            let v = w.vault();
            let q = search.text().to_string();
            let lb = list();
            let mut n = 0;
            for it in v.items.iter().filter(|i| i.deleted.is_none() && i.kind == model::LOGIN && i.matches(&q)) {
                let Some(tp) = Totp::parse(&it.login.totp) else { continue };
                n += 1;
                let r = adw::ActionRow::builder().title(glib_escape(&it.name)).subtitle(glib_escape(&it.login.username)).activatable(true).build();
                r.add_prefix(&item_tile(&w, it));
                let (tw, _) = totp_widget(&tp);
                tw.set_valign(gtk::Align::Center);
                crate::ui::widgets::add_end(&r, &tw);
                let (w2, it2) = (w.clone(), it.clone());
                r.connect_activated(move |_| {
                    if let Some(tp) = Totp::parse(&it2.login.totp) {
                        copy_secret(&w2, &it2, tp.code().0, n_("Verification code copied"));
                    }
                });
                lb.append(&r);
            }
            if n == 0 {
                holder.append(&message_view("preferences-system-time-symbolic", t("No verification codes"), Some(t("Add an authenticator key to a login to see its codes here."))));
            } else {
                holder.append(&label(t("Tap a code to copy it."), &["caption", "dim-label"]));
                holder.append(&lb);
            }
        })
    };
    {
        let r = render.clone();
        search.connect_search_changed(move |_| r());
    }
    render();
    let weak = holder.downgrade();
    w.subscribe(&holder, move |c| {
        if weak.upgrade().is_none() {
            return false;
        }
        if *c == Changed::Vault {
            render();
        }
        true
    });
    sub_page(t("Verification codes"), "codes", &sw, &[])
}

// ---------------------------------------------------------------------------------------- the tab

fn count_row(title: &str, icon_name: &str, n: usize, on: impl Fn() + 'static) -> adw::ActionRow {
    let r = row(Some(icon_name), title, None);
    r.add_suffix(&gtk::Label::builder().label(n.to_string()).css_classes(["ctrl-meta"]).build());
    r.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    r.set_activatable(true);
    r.connect_activated(move |_| on());
    r
}

fn new_item_menu(w: &Window, anchor: &impl IsA<gtk::Widget>) {
    let items = [model::LOGIN, model::CARD, model::IDENTITY, model::NOTE, model::SSH_KEY]
        .iter()
        .map(|k| {
            let (w, k) = (w.clone(), *k);
            Some(item(kind_icon(k), kind_name(k), move || crate::ui::edit::open_new(&w, Item::new(k), None)))
        })
        .collect();
    popup_menu(anchor, items);
}

fn sync_status(w: &Window) -> String {
    if w.i().syncing.get() {
        return t("Syncing…").into();
    }
    let a = w.session().map(|s| s.account()).unwrap_or_default();
    let when = if a.last_sync > 0 { crate::ui::widgets::when(a.last_sync) } else { t("never").into() };
    match w.i().sync_error.borrow().as_ref() {
        Some(_) => f("Offline copy from {when}", &[("when", &when)]),
        None => f("Synced {when}", &[("when", &when)]),
    }
}

pub fn view(w: &Window) -> gtk::ScrolledWindow {
    let (sw, col) = page_column();
    let head = hbox(8);
    head.set_margin_top(4);
    let add = gtk::Button::builder().css_classes(["pill-button"]).valign(gtk::Align::Center).build();
    add.set_child(Some(&adw::ButtonContent::builder().icon_name("list-add-symbolic").label(t("New")).can_shrink(true).build()));
    {
        let w = w.clone();
        add.connect_clicked(move |b| new_item_menu(&w, b));
    }
    head.append(&crate::ui::widgets::page_title(t("Vault"), Some(add.upcast_ref())));
    head.append(&add);
    col.append(&head);
    let status = gtk::Label::builder().xalign(0.0).css_classes(["ctrl-meta"]).margin_start(4).build();
    col.append(&status);
    // (With the keyboard open on a phone on its side the search field stands at the top.)
    crate::ui::room::only_with(w.widget(), &head);
    crate::ui::room::only_with(w.widget(), &status);
    let search = gtk::SearchEntry::builder().placeholder_text(t("Search the vault")).build();
    crate::ui::hint::fits(&search);
    search.add_css_class("card");
    search.set_margin_top(12);
    col.append(&search);
    let holder = vbox(0);
    col.append(&holder);
    let render: Rc<dyn Fn()> = {
        let (w, holder, search, status) = (w.clone(), holder.clone(), search.clone(), status.clone());
        Rc::new(move || {
            status.set_label(&sync_status(&w));
            clear(&holder);
            let v = w.vault();
            let q = search.text().to_string();
            let live: Vec<&Item> = v.items.iter().filter(|i| i.deleted.is_none()).collect();
            if !q.trim().is_empty() {
                let found: Vec<&Item> = live.iter().copied().filter(|i| i.matches(&q)).collect();
                holder.append(&section(&plural(found.len() as i64, "{n} result", "{n} results", &[]), &[]));
                if found.is_empty() {
                    holder.append(&message_view("edit-find-symbolic", t("No matches"), None));
                } else {
                    holder.append(&item_list(&w, &found, None));
                }
                return;
            }
            let kept = crate::ui::copy::line(&w);
            if let Some(l) = &kept {
                holder.append(l);
            }
            if kept.is_none() && v.items.is_empty() && !w.i().syncing.get() {
                holder.append(&message_view("vaultctrl-vault-symbolic", t("Your vault is empty"), Some(t("Add a login, card, identity, note or SSH key with New."))));
            }
            let favs: Vec<&Item> = live.iter().copied().filter(|i| i.favorite).collect();
            if !favs.is_empty() {
                holder.append(&section(t("Favourites"), &[]));
                holder.append(&item_list(&w, &favs, None));
            }
            holder.append(&section(t("Types"), &[]));
            let types = list();
            {
                let w2 = w.clone();
                types.append(&count_row(t("All items"), "view-list-symbolic", live.len(), move || w2.push(&list_page(&w2, t("All items"), Filter::All))));
            }
            let mut kinds = vec![model::LOGIN, model::CARD, model::IDENTITY, model::NOTE, model::SSH_KEY];
            for it in &live {
                if !kinds.contains(&it.kind) {
                    kinds.push(it.kind);
                }
            }
            for k in kinds {
                let n = live.iter().filter(|i| i.kind == k).count();
                let w2 = w.clone();
                types.append(&count_row(kind_plural(k), kind_icon(k), n, move || w2.push(&list_page(&w2, kind_plural(k), Filter::Kind(k)))));
            }
            holder.append(&types);
            let codes = live.iter().filter(|i| i.kind == model::LOGIN && !i.login.totp.is_empty()).count();
            if codes > 0 && prefs::load().show_totp_in_list {
                holder.append(&section(t("Verification codes"), &[]));
                let lb = list();
                let w2 = w.clone();
                lb.append(&count_row(t("Verification codes"), "preferences-system-time-symbolic", codes, move || w2.push(&codes_page(&w2))));
                holder.append(&lb);
            }
            holder.append(&section(t("Folders"), &[]));
            let fl = list();
            for fo in &v.folders {
                let n = live.iter().filter(|i| i.folder_id.as_deref() == Some(fo.id.as_str())).count();
                let (w2, id, name) = (w.clone(), fo.id.clone(), fo.name.clone());
                fl.append(&count_row(&fo.name, "folder-symbolic", n, move || w2.push(&list_page(&w2, &name, Filter::Folder(Some(id.clone()))))));
            }
            let none = live.iter().filter(|i| Filter::Folder(None).matches(i)).count();
            {
                let w2 = w.clone();
                fl.append(&count_row(t("No folder"), "folder-symbolic", none, move || w2.push(&list_page(&w2, t("No folder"), Filter::Folder(None)))));
            }
            holder.append(&fl);
            if !v.collections.is_empty() {
                holder.append(&section(t("Collections"), &[]));
                let cl = list();
                for c in &v.collections {
                    let n = live.iter().filter(|i| i.collection_ids.contains(&c.id)).count();
                    let org = v.orgs.iter().find(|o| o.id == c.org_id).map(|o| o.name.clone()).unwrap_or_default();
                    let (w2, id, name) = (w.clone(), c.id.clone(), c.name.clone());
                    let r = count_row(&c.name, "system-users-symbolic", n, move || w2.push(&list_page(&w2, &name, Filter::Collection(id.clone()))));
                    r.set_subtitle(&glib_escape(&org));
                    cl.append(&r);
                }
                holder.append(&cl);
            }
            holder.append(&section(t("Trash"), &[]));
            let tl = list();
            let n = v.items.iter().filter(|i| i.deleted.is_some()).count();
            {
                let w2 = w.clone();
                tl.append(&count_row(t("Trash"), "user-trash-symbolic", n, move || w2.push(&list_page(&w2, t("Trash"), Filter::Trash))));
            }
            holder.append(&tl);
        })
    };
    {
        let r = render.clone();
        search.connect_search_changed(move |_| r());
    }
    render();
    let weak = holder.downgrade();
    w.subscribe(&holder, move |c| {
        if weak.upgrade().is_none() {
            return false;
        }
        if matches!(c, Changed::Vault | Changed::Syncing | Changed::Prefs) {
            render();
        }
        true
    });
    sw
}

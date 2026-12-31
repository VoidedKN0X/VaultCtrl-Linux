// SPDX-License-Identifier: GPL-3.0-only
//! An item, as the Bitwarden apps show it: credentials with copy buttons, hidden values behind an
//! eye, the verification code with its countdown, websites, card, identity, SSH key, notes, custom
//! fields, attachments (download, add, delete), password history and when it changed. Its menu
//! edits, clones, moves it to the trash, restores or deletes it, and sets its collections.

use std::rc::Rc;

use adw::prelude::*;
use gtk::{gio, glib};

use crate::i18n::{f, n_, plural, t};
use crate::rt;
use crate::ui::clip;
use crate::ui::vault::{copy_secret, kind_icon, kind_name, launchable, totp_widget};
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};
use vaultcore::bw::model::{self, Item, Vault};
use vaultcore::bw::totp::Totp;

const DOTS: &str = "••••••••";

/// The name of the field that a linked custom field stands for, where there is one.
pub fn linked_name(id: u32) -> Option<&'static str> {
    Some(match id {
        100 => t("Username"),
        101 => t("Password"),
        300 => t("Cardholder name"),
        301 => t("Expiry month"),
        302 => t("Expiry year"),
        303 => t("Security code"),
        304 => t("Brand"),
        305 => t("Number"),
        _ => return None,
    })
}

/// A plain value with a copy button.
fn value_row(title: &str, value: &str, copy_msg: Option<&'static str>, mono: bool) -> adw::ActionRow {
    let r = adw::ActionRow::builder().title(glib_escape(title)).subtitle(glib_escape(value)).subtitle_selectable(true).build();
    r.add_css_class("property");
    if mono {
        r.add_css_class("mono-subtitle");
    }
    if let Some(msg) = copy_msg {
        let b = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
        let v = value.to_string();
        b.connect_clicked(move |_| clip::copy(&v, false, t(msg)));
        r.add_suffix(&b);
    }
    r
}

/// A hidden value: dots until the eye is tapped (after the master password for re-prompt items).
fn secret_row(w: &Window, it: &Item, title: &str, value: &str, copy_msg: &'static str) -> adw::ActionRow {
    let r = adw::ActionRow::builder().title(glib_escape(title)).subtitle(DOTS).build();
    r.add_css_class("property");
    r.add_css_class("mono-subtitle");
    let can_view = it.view_password || copy_msg != "Password copied";
    let eye = gtk::ToggleButton::builder().icon_name("view-reveal-symbolic").tooltip_text(t("Show")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).sensitive(can_view).build();
    {
        let (r2, v, w, it) = (r.clone(), value.to_string(), w.clone(), it.clone());
        let confirmed = Rc::new(std::cell::Cell::new(!it.reprompt));
        eye.connect_toggled(move |b| {
            if !b.is_active() {
                r2.set_subtitle(DOTS);
                r2.set_subtitle_selectable(false);
                b.set_icon_name("view-reveal-symbolic");
                return;
            }
            if !confirmed.get() {
                b.set_active(false);
                let (b2, c2) = (b.clone(), confirmed.clone());
                crate::ui::lock::reprompt(&w, move || {
                    c2.set(true);
                    b2.set_active(true);
                });
                return;
            }
            r2.set_subtitle(&glib_escape(&v));
            r2.set_subtitle_selectable(true);
            b.set_icon_name("view-conceal-symbolic");
        });
    }
    r.add_suffix(&eye);
    let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).sensitive(can_view).build();
    {
        let (w, it, v) = (w.clone(), it.clone(), value.to_string());
        copy.connect_clicked(move |_| copy_secret(&w, &it, v.clone(), copy_msg));
    }
    r.add_suffix(&copy);
    r
}

fn card_group(title: &str) -> (gtk::Box, gtk::ListBox) {
    let b = vbox(0);
    b.append(&section(title, &[]));
    let l = list();
    b.append(&l);
    (b, l)
}

fn match_name(m: Option<u8>) -> &'static str {
    match m {
        Some(0) => t("Base domain"),
        Some(1) => t("Host"),
        Some(2) => t("Starts with"),
        Some(3) => t("Exact"),
        Some(4) => t("Regular expression"),
        Some(5) => t("Never"),
        _ => t("Default"),
    }
}

pub fn identity_title(k: &str) -> &'static str {
    match k {
        "title" => t("Title"),
        "firstName" => t("First name"),
        "middleName" => t("Middle name"),
        "lastName" => t("Last name"),
        "address1" => t("Address 1"),
        "address2" => t("Address 2"),
        "address3" => t("Address 3"),
        "city" => t("City / Town"),
        "state" => t("State / Province"),
        "postalCode" => t("Postcode"),
        "country" => t("Country"),
        "company" => t("Company"),
        "email" => t("E-mail"),
        "phone" => t("Phone"),
        "ssn" => t("National insurance number"),
        "username" => t("Username"),
        "passportNumber" => t("Passport number"),
        "licenseNumber" => t("Licence number"),
        _ => "",
    }
}

/// "accountNumber" → "Account number" for the newer item types' fields.
pub fn humanize(key: &str) -> String {
    let mut out = String::new();
    for (i, c) in key.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            out.push(' ');
            out.extend(c.to_lowercase());
        } else if i == 0 {
            out.extend(c.to_uppercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn save_attachment(w: &Window, item_id: &str, att: &model::Attachment) {
    let (w, item_id, att_id, name) = (w.clone(), item_id.to_string(), att.id.clone(), att.file_name.clone());
    let at = crate::ui::lock::locks();
    crate::ui::lock::expect_return();
    let d = gtk::FileDialog::builder().title(t("Save attachment")).initial_name(&name).modal(true).build();
    let parent = w.widget().clone();
    d.save(Some(&parent), gio::Cancellable::NONE, move |r| {
        let Some(path) = r.ok().and_then(|f| f.path()) else { return };
        if w.locked_since(at) {
            return;
        }
        let Some(s) = w.session() else { return };
        w.toast(t("Downloading…"));
        let w = w.clone();
        rt::spawn_local(async move {
            let r = rt::run(async move {
                let data = s.download_attachment(&item_id, &att_id).await?;
                crate::data::save_as::write(&path, &data[..])?;
                Ok::<_, anyhow::Error>(())
            })
            .await;
            match r {
                Ok(()) => w.toast(t("Attachment saved")),
                Err(e) => w.toast(&f("Couldn't download: {error}", &[("error", &crate::i18n::err(&e))])),
            }
        });
    });
}

fn add_attachment(w: &Window, item_id: &str) {
    let (w, item_id) = (w.clone(), item_id.to_string());
    let at = crate::ui::lock::locks();
    crate::ui::lock::expect_return();
    let d = gtk::FileDialog::builder().title(t("Add attachment")).modal(true).build();
    let parent = w.widget().clone();
    d.open(Some(&parent), gio::Cancellable::NONE, move |r| {
        let Some(path) = r.ok().and_then(|f| f.path()) else { return };
        if w.locked_since(at) {
            return;
        }
        let Some(s) = w.session() else { return };
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "attachment".into());
        match std::fs::metadata(&path) {
            Ok(m) if m.len() > 100 * 1024 * 1024 => {
                w.toast(t("Attachments can be at most 100 MB"));
                return;
            }
            Err(_) => return,
            _ => {}
        }
        w.toast(t("Uploading…"));
        let w = w.clone();
        rt::spawn_local(async move {
            let r = rt::run(async move {
                let data = std::fs::read(&path)?;
                s.upload_attachment(&item_id, &name, data).await
            })
            .await;
            match r {
                Ok(()) => {
                    w.toast(t("Attachment added"));
                    w.refresh().await;
                }
                Err(e) => {
                    w.toast(&crate::i18n::failed(t("Couldn't upload: {error}"), &e));
                    w.refresh().await;
                }
            }
        });
    });
}

fn run(w: &Window, done_msg: &'static str, pop: bool, fut: impl std::future::Future<Output = anyhow::Result<()>> + Send + 'static) {
    let w = w.clone();
    rt::spawn_local(async move {
        match rt::run(fut).await {
            Ok(()) => {
                w.toast(t(done_msg));
                w.refresh().await;
                if pop {
                    w.pop();
                }
            }
            Err(e) => {
                w.toast(&crate::i18n::err(&e));
                // (A lost answer was looked up with a sync.)
                w.refresh().await;
            }
        }
    });
}

fn collections_sheet(w: &Window, it: &Item) {
    let v = w.vault();
    let col = vbox(12);
    col.set_margin_start(20);
    col.set_margin_end(20);
    col.set_margin_bottom(20);
    let lb = list();
    let mut checks = vec![];
    for c in v.collections.iter().filter(|c| Some(&c.org_id) == it.org_id.as_ref() && !c.read_only) {
        let cb = gtk::CheckButton::builder().active(it.collection_ids.contains(&c.id)).build();
        let r = adw::ActionRow::builder().title(glib_escape(&c.name)).build();
        crate::ui::widgets::activates(&r, &cb);
        r.add_prefix(&cb);
        lb.append(&r);
        checks.push((c.id.clone(), cb));
    }
    col.append(&lb);
    let save = primary(t("Save"));
    col.append(&save);
    let d = sheet(w.widget(), t("Collections"), &col);
    let (w, id) = (w.clone(), it.id.clone());
    save.connect_clicked(move |_| {
        let chosen: Vec<String> = checks.iter().filter(|(_, c)| c.is_active()).map(|(id, _)| id.clone()).collect();
        if chosen.is_empty() {
            w.toast(t("Pick at least one collection"));
            return;
        }
        d.close();
        let Some(s) = w.session() else { return };
        let id = id.clone();
        run(&w, n_("Collections saved"), false, async move { s.set_collections(&id, &chosen).await });
    });
}

fn more_menu(w: &Window, it: &Item, anchor: &gtk::Button) {
    let mut items: Vec<Option<MenuItem>> = vec![];
    let Some(s) = w.session() else { return };
    if it.deleted.is_none() {
        if it.edit {
            let (w2, it2) = (w.clone(), it.clone());
            items.push(Some(item("mail-attachment-symbolic", t("Add attachment"), move || add_attachment(&w2, &it2.id))));
        }
        if it.org_id.is_some() && it.edit {
            let (w2, it2) = (w.clone(), it.clone());
            items.push(Some(item("system-users-symbolic", t("Collections"), move || collections_sheet(&w2, &it2))));
        }
        if it.org_id.is_none() {
            let (w2, it2) = (w.clone(), it.clone());
            items.push(Some(item("edit-copy-symbolic", t("Clone"), move || {
                let mut c = it2.clone();
                c.id.clear();
                c.name = f("{name} - Clone", &[("name", &it2.name)]);
                c.attachments.clear();
                c.raw = serde_json::Value::Null;
                crate::ui::edit::open_new(&w2, c, None);
            })));
        }
        if it.edit {
            items.push(None);
            let (w2, id, s2) = (w.clone(), it.id.clone(), s.clone());
            items.push(Some(danger_item("user-trash-symbolic", t("Move to trash"), move || {
                let (w3, id2, s3) = (w2.clone(), id.clone(), s2.clone());
                confirm(w2.widget(), t("Move to the trash?"), Some(t("You can restore it from the trash for 30 days.")), t("Move to trash"), true, move || {
                    let (s4, id3) = (s3.clone(), id2.clone());
                    run(&w3, n_("Moved to the trash"), true, async move { s4.trash(&id3).await });
                });
            })));
        }
    } else if it.edit {
        let (w2, id, s2) = (w.clone(), it.id.clone(), s.clone());
        items.push(Some(item("edit-undo-symbolic", t("Restore"), move || {
            let (s3, id2) = (s2.clone(), id.clone());
            run(&w2, n_("Restored"), true, async move { s3.restore(&id2).await });
        })));
        let (w2, id, s2) = (w.clone(), it.id.clone(), s.clone());
        items.push(Some(danger_item("edit-delete-symbolic", t("Delete for good"), move || {
            let (w3, id2, s3) = (w2.clone(), id.clone(), s2.clone());
            confirm(w2.widget(), t("Delete for good?"), Some(t("This can't be undone.")), t("Delete"), true, move || {
                let (s4, id3) = (s3.clone(), id2.clone());
                run(&w3, n_("Deleted"), true, async move { s4.delete_forever(&id3).await });
            });
        })));
    }
    if items.is_empty() {
        items.push(Some(item("help-about-symbolic", t("Read-only: you can't change this item"), || {})));
    }
    popup_menu(anchor, items);
}

fn history_sheet(w: &Window, it: &Item) {
    let col = vbox(12);
    col.set_margin_start(20);
    col.set_margin_end(20);
    col.set_margin_bottom(20);
    let lb = list();
    for h in &it.history {
        let r = secret_row(w, it, &date(&h.last_used), &h.password, n_("Password copied"));
        lb.append(&r);
    }
    col.append(&lb);
    sheet(w.widget(), t("Password history"), &col);
}

/// `copy`: it's in the saved copy `v`, so its files can't be had (they aren't on the phone).
fn build(w: &Window, v: &Vault, it: &Item, col: &gtk::Box, copy: bool) {
    // The head: tile, name, type and owner.
    let head = hbox(14);
    head.set_margin_top(6);
    let tile_img = icon(kind_icon(it.kind), 22, &["ctrl-tile-big"]);
    tile_img.set_size_request(48, 48);
    tile_img.set_valign(gtk::Align::Center); // (Beside two lines of title it stays square.)
    head.append(&tile_img);
    let names = vbox(2);
    names.set_valign(gtk::Align::Center);
    names.append(&label(if it.name.is_empty() { t("(no name)") } else { &it.name }, &["title-2"]));
    let owner = it.org_id.as_ref().and_then(|o| v.orgs.iter().find(|x| &x.id == o)).map(|o| o.name.clone());
    let meta = match owner {
        Some(o) => format!("{} · {o}", kind_name(it.kind)),
        None => kind_name(it.kind).to_string(),
    };
    names.append(&label(&meta, &["ctrl-meta"]));
    head.append(&names);
    col.append(&head);
    if it.broken {
        col.append(&label(t("Part of this item couldn't be decrypted."), &["error-text"]));
    }
    if it.deleted.is_some() {
        col.append(&label(&f("In the trash since {date}", &[("date", &date(it.deleted.as_deref().unwrap_or("")))]), &["ctrl-chip", "warn"]));
    }
    match it.kind {
        model::LOGIN => {
            let l = &it.login;
            if !l.username.is_empty() || !l.password.is_empty() || !l.totp.is_empty() || l.passkeys > 0 {
                let (g, lb) = card_group(t("Login credentials"));
                if !l.username.is_empty() {
                    lb.append(&value_row(t("Username"), &l.username, Some(n_("Username copied")), false));
                }
                if !l.password.is_empty() {
                    let r = secret_row(w, it, t("Password"), &l.password, n_("Password copied"));
                    lb.append(&r);
                }
                if let Some(tp) = Totp::parse(&l.totp) {
                    let r = adw::ActionRow::builder().title(t("Verification code (TOTP)")).build();
                    r.add_css_class("property");
                    let (tw, _) = totp_widget(&tp);
                    tw.set_valign(gtk::Align::Center);
                    crate::ui::widgets::add_end(&r, &tw);
                    let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                    let (w2, it2) = (w.clone(), it.clone());
                    copy.connect_clicked(move |_| {
                        if let Some(tp) = Totp::parse(&it2.login.totp) {
                            copy_secret(&w2, &it2, tp.code().0, n_("Verification code copied"));
                        }
                    });
                    r.add_suffix(&copy);
                    lb.append(&r);
                } else if !l.totp.is_empty() {
                    lb.append(&value_row(t("Authenticator key"), t("Not a key VaultCtrl can read"), None, false));
                }
                if l.passkeys > 0 {
                    lb.append(&row(Some("channel-secure-symbolic"), t("Passkey"), Some(t("Stored with this login. VaultCtrl keeps it, but can't use passkeys."))));
                }
                col.append(&g);
            }
            if l.uris.iter().any(|u| !u.uri.is_empty()) {
                let (g, lb) = card_group(t("Websites"));
                for u in l.uris.iter().filter(|u| !u.uri.is_empty()) {
                    let r = value_row(t("Website"), &u.uri, Some(n_("Website copied")), false);
                    if u.match_type.is_some() {
                        r.set_title(&glib_escape(&f("Website · {match}", &[("match", &match_name(u.match_type))])));
                    }
                    let open = gtk::Button::builder().icon_name("web-browser-symbolic").tooltip_text(t("Open website")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                    let (w2, uri) = (w.clone(), u.uri.clone());
                    open.connect_clicked(move |_| open_uri(w2.widget(), &launchable(&uri)));
                    r.add_suffix(&open);
                    lb.append(&r);
                }
                col.append(&g);
            }
        }
        model::CARD => {
            let c = &it.card;
            let (g, lb) = card_group(t("Card details"));
            if !c.cardholder_name.is_empty() {
                lb.append(&value_row(t("Cardholder name"), &c.cardholder_name, Some(n_("Name copied")), false));
            }
            if !c.brand.is_empty() {
                lb.append(&value_row(t("Brand"), &c.brand, None, false));
            }
            if !c.number.is_empty() {
                lb.append(&secret_row(w, it, t("Number"), &c.number, n_("Number copied")));
            }
            if !c.exp_month.is_empty() || !c.exp_year.is_empty() {
                lb.append(&value_row(t("Expiry date"), &format!("{} / {}", c.exp_month, c.exp_year), None, false));
            }
            if !c.code.is_empty() {
                lb.append(&secret_row(w, it, t("Security code"), &c.code, n_("Security code copied")));
            }
            col.append(&g);
        }
        model::IDENTITY => {
            let id = &it.identity;
            let (g, lb) = card_group(t("Personal details"));
            let name = id.full_name();
            if !name.is_empty() {
                lb.append(&value_row(t("Name"), &name, Some(n_("Name copied")), false));
            }
            for k in ["username", "company", "ssn", "passportNumber", "licenseNumber"] {
                let val = id.get(k);
                if !val.is_empty() {
                    if k == "ssn" || k == "passportNumber" {
                        lb.append(&secret_row(w, it, identity_title(k), val, n_("Copied")));
                    } else {
                        lb.append(&value_row(identity_title(k), val, Some(n_("Copied")), false));
                    }
                }
            }
            col.append(&g);
            if !id.email.is_empty() || !id.phone.is_empty() {
                let (g, lb) = card_group(t("Contact details"));
                if !id.email.is_empty() {
                    lb.append(&value_row(t("E-mail"), &id.email, Some(n_("E-mail copied")), false));
                }
                if !id.phone.is_empty() {
                    lb.append(&value_row(t("Phone"), &id.phone, Some(n_("Phone copied")), false));
                }
                col.append(&g);
            }
            let address: Vec<&str> = [id.address1.as_str(), &id.address2, &id.address3].into_iter().filter(|s| !s.is_empty()).collect();
            let city: Vec<&str> = [id.postal_code.as_str(), &id.city, &id.state].into_iter().filter(|s| !s.is_empty()).collect();
            let mut lines: Vec<String> = address.iter().map(|s| s.to_string()).collect();
            if !city.is_empty() {
                lines.push(city.join(" "));
            }
            if !id.country.is_empty() {
                lines.push(id.country.clone());
            }
            if !lines.is_empty() {
                let (g, lb) = card_group(t("Address"));
                lb.append(&value_row(t("Address"), &lines.join("\n"), Some(n_("Address copied")), false));
                col.append(&g);
            }
        }
        model::SSH_KEY => {
            let k = &it.ssh;
            let (g, lb) = card_group(t("SSH key"));
            if !k.private_key.is_empty() {
                lb.append(&secret_row(w, it, t("Private key"), &k.private_key, n_("Private key copied")));
            }
            if !k.public_key.is_empty() {
                lb.append(&value_row(t("Public key"), &k.public_key, Some(n_("Public key copied")), true));
            }
            if !k.fingerprint.is_empty() {
                lb.append(&value_row(t("Fingerprint"), &k.fingerprint, Some(n_("Fingerprint copied")), true));
            }
            col.append(&g);
        }
        model::NOTE => {}
        _ => {
            let (g, lb) = card_group(kind_name(it.kind));
            for x in it.extra.iter().filter(|x| !x.value.is_empty()) {
                let secret = ["pin", "accountNumber", "routingNumber", "licenseNumber", "passportNumber", "iban", "nationalIdentificationNumber"].contains(&x.key.as_str());
                if secret {
                    lb.append(&secret_row(w, it, &humanize(&x.key), &x.value, n_("Copied")));
                } else {
                    lb.append(&value_row(&humanize(&x.key), &x.value, Some(n_("Copied")), false));
                }
            }
            col.append(&g);
        }
    }
    if !it.notes.is_empty() {
        let (g, _) = card_group(t("Notes"));
        g.remove(&g.last_child().unwrap());
        let card = vbox(8);
        card.add_css_class("ctrl-card");
        let text = gtk::Label::builder().label(&it.notes).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).xalign(0.0).selectable(true).build();
        card.append(&text);
        let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy")).css_classes(["flat", "circular"]).halign(gtk::Align::End).build();
        let (w2, it2) = (w.clone(), it.clone());
        copy.connect_clicked(move |_| copy_secret(&w2, &it2, it2.notes.clone(), n_("Note copied")));
        card.append(&copy);
        g.append(&card);
        col.append(&g);
    }
    if !it.fields.is_empty() {
        let (g, lb) = card_group(t("Custom fields"));
        for fl in &it.fields {
            let name = if fl.name.is_empty() { t("(no name)") } else { fl.name.as_str() };
            match fl.kind {
                1 => lb.append(&secret_row(w, it, name, &fl.value, n_("Copied"))),
                2 => {
                    let r = adw::ActionRow::builder().title(glib_escape(name)).build();
                    r.add_suffix(&gtk::CheckButton::builder().active(fl.value == "true").sensitive(false).valign(gtk::Align::Center).build());
                    lb.append(&r);
                }
                3 => {
                    let target = fl.linked_id.and_then(linked_name).unwrap_or(t("Another field"));
                    lb.append(&value_row(name, &f("Linked to {field}", &[("field", &target)]), None, false));
                }
                _ => lb.append(&value_row(name, &fl.value, Some(n_("Copied")), false)),
            }
        }
        col.append(&g);
    }
    if !it.attachments.is_empty() {
        let (g, lb) = card_group(t("Attachments"));
        for a in &it.attachments {
            let r = adw::ActionRow::builder().title(glib_escape(if a.file_name.is_empty() { t("(unreadable name)") } else { &a.file_name })).subtitle(glib_escape(&a.size_name)).build();
            r.add_prefix(&tile("mail-attachment-symbolic"));
            if copy {
                lb.append(&r);
                continue;
            }
            let dl = gtk::Button::builder().icon_name("document-save-symbolic").tooltip_text(t("Download")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
            let (w2, id, a2) = (w.clone(), it.id.clone(), a.clone());
            dl.connect_clicked(move |_| save_attachment(&w2, &id, &a2));
            r.add_suffix(&dl);
            if it.edit && it.deleted.is_none() {
                let del = gtk::Button::builder().icon_name("user-trash-symbolic").tooltip_text(t("Delete")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                let (w2, id, aid, name) = (w.clone(), it.id.clone(), a.id.clone(), a.file_name.clone());
                del.connect_clicked(move |_| {
                    let (w3, id2, aid2) = (w2.clone(), id.clone(), aid.clone());
                    confirm(w2.widget(), &f("Delete {name}?", &[("name", &name)]), None, t("Delete"), true, move || {
                        let Some(s) = w3.session() else { return };
                        let (id3, aid3) = (id2.clone(), aid2.clone());
                        run(&w3, n_("Attachment deleted"), false, async move { s.delete_attachment(&id3, &aid3).await });
                    });
                });
                r.add_suffix(&del);
            }
            lb.append(&r);
        }
        col.append(&g);
    }
    // Where it is and when it changed.
    let (g, lb) = card_group(t("Item information"));
    if let Some(fo) = it.folder_id.as_ref().and_then(|id| v.folders.iter().find(|x| &x.id == id)) {
        lb.append(&row(Some("folder-symbolic"), t("Folder"), Some(&fo.name)));
    }
    let cols: Vec<String> = it.collection_ids.iter().filter_map(|c| v.collections.iter().find(|x| &x.id == c).map(|x| x.name.clone())).collect();
    if !cols.is_empty() {
        lb.append(&row(Some("system-users-symbolic"), t("Collections"), Some(&cols.join(", "))));
    }
    if it.reprompt {
        lb.append(&row(Some("system-lock-screen-symbolic"), t("Master password re-prompt"), Some(t("On"))));
    }
    if !it.history.is_empty() {
        let (w2, it2) = (w.clone(), it.clone());
        lb.append(&nav_row(t("Password history"), Some(&plural(it.history.len() as i64, "{n} earlier password", "{n} earlier passwords", &[])), Some("document-open-recent-symbolic"), move || history_sheet(&w2, &it2)));
    }
    let mut dates = vec![];
    if !it.created.is_empty() {
        dates.push(f("Created {date}", &[("date", &date(&it.created))]));
    }
    if !it.revision.is_empty() {
        dates.push(f("Updated {date}", &[("date", &date(&it.revision))]));
    }
    if !it.login.password_revision.is_empty() {
        dates.push(f("Password updated {date}", &[("date", &date(&it.login.password_revision))]));
    }
    lb.append(&row(Some("preferences-system-time-symbolic"), t("History"), Some(&dates.join("\n"))));
    col.append(&g);
}

/// Opens the item `id` of the saved copy `v`: only to read.
pub fn open_copied(w: &Window, v: &Vault, id: &str) {
    let Some(it) = v.items.iter().find(|i| i.id == id) else { return };
    let (sw, col) = page_column();
    // A tap on a long note doesn't jump to its end.
    crate::ui::stays::stays(&sw);
    col.set_spacing(4);
    build(w, v, it, &col, true);
    w.push(&sub_page(kind_name(it.kind), "copyitem", &sw, &[]));
}

/// Opens the item `id`.
pub fn open(w: &Window, id: &str) {
    let Some(it) = w.item(id) else { return };
    let (sw, col) = page_column();
    // A tap on a long note doesn't jump to its end.
    crate::ui::stays::stays(&sw);
    col.set_spacing(4);
    build(w, &w.vault(), &it, &col, false);
    let edit = square("document-edit-symbolic", t("Edit"));
    edit.set_visible(it.edit && it.deleted.is_none());
    {
        let (w, id) = (w.clone(), it.id.clone());
        edit.connect_clicked(move |_| {
            if let Some(it) = w.item(&id) {
                crate::ui::edit::open_edit(&w, it);
            }
        });
    }
    let fav = gtk::ToggleButton::builder().icon_name(if it.favorite { "starred-symbolic" } else { "non-starred-symbolic" }).active(it.favorite).tooltip_text(t("Favourite")).css_classes(["square-button"]).valign(gtk::Align::Center).visible(it.edit && it.deleted.is_none()).build();
    {
        let (w, id) = (w.clone(), it.id.clone());
        fav.connect_toggled(move |b| {
            b.set_icon_name(if b.is_active() { "starred-symbolic" } else { "non-starred-symbolic" });
            let Some(mut it) = w.item(&id) else { return };
            if it.favorite == b.is_active() {
                return;
            }
            it.favorite = b.is_active();
            let Some(s) = w.session() else { return };
            run(&w, if it.favorite { n_("Added to favourites") } else { n_("Removed from favourites") }, false, async move { s.save_item(&it, &[], &Default::default()).await.map(|_| ()) });
        });
    }
    let more = square("view-more-symbolic", t("More"));
    {
        let (w, id) = (w.clone(), it.id.clone());
        more.connect_clicked(move |b| {
            if let Some(it) = w.item(&id) {
                more_menu(&w, &it, b);
            }
        });
    }
    let page = sub_page(kind_name(it.kind), "item", &sw, &[fav.upcast_ref(), edit.upcast_ref(), more.upcast_ref()]);
    // Redraw after a change (sync, an edit, an attachment); leave when it's gone.
    let (weak, w2, id) = (col.downgrade(), w.clone(), it.id.clone());
    w.subscribe(&col, move |c| {
        let Some(col) = weak.upgrade() else { return false };
        if *c == Changed::Vault {
            match w2.item(&id) {
                Some(it) => {
                    clear(&col);
                    build(&w2, &w2.vault(), &it, &col, false);
                }
                None => {
                    if col.root().is_some() && w2.unlocked() {
                        let w3 = w2.clone();
                        glib::idle_add_local_once(move || {
                            if w3.nav().visible_page().and_then(|p| p.tag()).as_deref() == Some("item") {
                                w3.pop();
                            }
                        });
                    }
                }
            }
        }
        true
    });
    w.push(&page);
}

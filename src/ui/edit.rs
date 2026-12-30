// SPDX-License-Identifier: GPL-3.0-only
//! Adding and editing items: every field of logins (websites with their match type, authenticator
//! key, generator), cards, identities, secure notes and SSH keys (generate an Ed25519 key, or paste
//! one: the public key and fingerprint are read from it), custom fields, folder, favourite,
//! master password re-prompt, and for new items the organisation and collections. A changed
//! password goes into the password history. Everything is encrypted before it leaves the phone.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use crate::i18n::{n_, t};
use crate::rt;
use crate::ui::vault::kind_name;
use crate::ui::widgets::*;
use crate::ui::window::Window;
use vaultcore::bw::model::{self, Field, Item, Uri};

type Shared = Rc<RefCell<Item>>;

fn entry_row_bound(title: &str, value: &str, it: &Shared, set: impl Fn(&mut Item, String) + 'static) -> adw::EntryRow {
    let r = adw::EntryRow::builder().title(glib_escape(title)).text(value).build();
    crate::ui::hint::fits(&r);
    let it = it.clone();
    r.connect_changed(move |e| set(&mut it.borrow_mut(), e.text().to_string()));
    r
}

fn password_row_bound(title: &str, value: &str, it: &Shared, set: impl Fn(&mut Item, String) + 'static) -> adw::PasswordEntryRow {
    let r = adw::PasswordEntryRow::builder().title(glib_escape(title)).text(value).build();
    crate::ui::hint::fits(&r);
    let it = it.clone();
    r.connect_changed(move |e| set(&mut it.borrow_mut(), e.text().to_string()));
    r
}

fn group_box(title: &str) -> (gtk::Box, gtk::ListBox) {
    let b = vbox(0);
    b.append(&section(title, &[]));
    let l = list();
    b.append(&l);
    (b, l)
}

/// `options` (key, label) with what is stored among them, as it is: another app may have written "02" for "2", or a brand
/// that isn't in the list (then under `label`). Its key is the stored text itself, so choosing it changes nothing.
fn with_stored(mut options: Vec<(String, String)>, stored: &str, label: &str) -> Vec<(String, String)> {
    if options.iter().any(|o| o.0 == stored) {
        return options;
    }
    // A number with zeros in front is that number.
    let number = Some(stored).filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).map(|s| s.trim_start_matches('0')).filter(|s| !s.is_empty());
    match options.iter_mut().find(|o| Some(o.0.as_str()) == number) {
        Some(o) => o.0 = stored.to_string(),
        // (Behind "Choose", where the list has that.)
        None => options.insert(options.first().is_some_and(|o| o.0.is_empty()) as usize, (stored.to_string(), label.to_string())),
    }
    options
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_is_stored_is_in_the_list_as_it_is() {
        let months = || -> Vec<(String, String)> { std::iter::once((String::new(), "Choose".to_string())).chain((1..=12).map(|m| (m.to_string(), format!("{m:02}")))).collect() };
        // Known, or nothing stored: the list stays as it was.
        assert_eq!(super::with_stored(months(), "", ""), months());
        assert_eq!(super::with_stored(months(), "2", "2"), months());
        // "02" is February, and stays "02".
        let l = super::with_stored(months(), "02", "02");
        assert_eq!((l.len(), &l[2]), (13, &("02".to_string(), "02".to_string())));
        // Anything else is shown as it is.
        for odd in ["13", "0", "00", "+2", " 2", "2 ", "Feb", "\u{662}"] {
            let l = super::with_stored(months(), odd, odd);
            assert_eq!((l.len(), &l[1]), (14, &(odd.to_string(), odd.to_string())), "{odd}");
        }
        let l = super::with_stored(vec![(String::new(), "Choose".into()), ("Visa".into(), "Visa".into())], "visa", "visa");
        assert_eq!(l[1], ("visa".to_string(), "visa".to_string()));
        assert_eq!(l.len(), 3);
    }

    #[test]
    fn a_link_that_is_not_in_the_list_is_shown() {
        let two = || vec![("100".to_string(), "Username".to_string()), ("101".to_string(), "Password".to_string())];
        assert_eq!(super::with_stored(two(), "101", "Password"), two());
        // An identity's: the number, first in the list, which has no "Choose".
        assert_eq!(super::with_stored(two(), "412", "412")[0], ("412".to_string(), "412".to_string()));
        assert_eq!(super::with_stored(two(), "304", "Brand")[0], ("304".to_string(), "Brand".to_string()));
        // Linked to nothing: that stays so too.
        assert_eq!(super::with_stored(two(), "", "Choose")[0], (String::new(), "Choose".to_string()));
        assert_eq!(super::with_stored(two(), "412", "412").len(), 3);
    }
}

/// A drop-down row choosing one of `options` (key, label).
fn combo_row(title: &str, options: &[(String, String)], selected: &str, on: impl Fn(&str) + 'static) -> adw::ComboRow {
    let labels: Vec<&str> = options.iter().map(|o| o.1.as_str()).collect();
    let model = gtk::StringList::new(&labels);
    // Plain text: a combo row doesn't read its title as markup, so an escaped "Type d'élément" showed
    // "d&apos;élément".
    let r = adw::ComboRow::builder().title(title).use_markup(false).model(&model).build();
    let idx = options.iter().position(|o| o.0 == selected).unwrap_or(0);
    r.set_selected(idx as u32);
    // Large text: the chosen one below the title; beside it a few letters were left of it.
    r.set_use_subtitle(crate::ui::widgets::large_text());
    // (The row itself fills it in only when another one is chosen, not for the first of the list.)
    if let Some(o) = options.get(idx).filter(|_| crate::ui::widgets::large_text()) {
        r.set_subtitle(&o.1);
    }
    let keys: Vec<String> = options.iter().map(|o| o.0.clone()).collect();
    r.connect_selected_notify(move |r| {
        if let Some(k) = keys.get(r.selected() as usize) {
            on(k);
        }
    });
    r
}

fn notes_view(it: &Shared) -> gtk::Box {
    let b = vbox(0);
    b.append(&section(t("Notes"), &[]));
    let tv = gtk::TextView::builder().wrap_mode(gtk::WrapMode::WordChar).accepts_tab(false).top_margin(12).bottom_margin(12).left_margin(14).right_margin(14).build();
    tv.buffer().set_text(&it.borrow().notes);
    tv.add_css_class("notes-edit");
    tv.set_size_request(-1, 120);
    crate::ui::widgets::follows_cursor(&tv);
    let it2 = it.clone();
    tv.buffer().connect_changed(move |buf| {
        let (s, e) = buf.bounds();
        it2.borrow_mut().notes = buf.text(&s, &e, false).to_string();
    });
    let frame = gtk::Frame::builder().child(&tv).css_classes(["ctrl-card", "flush", "notes-frame"]).build();
    b.append(&frame);
    b
}

fn match_options() -> Vec<(String, String)> {
    vec![
        ("".into(), t("Default").into()),
        ("0".into(), t("Base domain").into()),
        ("1".into(), t("Host").into()),
        ("2".into(), t("Starts with").into()),
        ("3".into(), t("Exact").into()),
        ("4".into(), t("Regular expression").into()),
        ("5".into(), t("Never").into()),
    ]
}

fn uris_section(w: &Window, it: &Shared) -> gtk::Box {
    let b = vbox(0);
    b.append(&section(t("Websites"), &[]));
    let lb = list();
    b.append(&lb);
    let add = gtk::Button::builder().css_classes(["flat"]).halign(gtk::Align::Start).margin_top(6).build();
    add.set_child(Some(&adw::ButtonContent::builder().icon_name("list-add-symbolic").label(t("Add website")).can_shrink(true).build()));
    b.append(&add);
    let render: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
    let draw: Rc<dyn Fn()> = {
        let (lb, it, render) = (lb.clone(), it.clone(), render.clone());
        let _ = w;
        Rc::new(move || {
            while let Some(c) = lb.first_child() {
                lb.remove(&c);
                crate::ui::release::removed(&c);
            }
            let n = it.borrow().login.uris.len();
            for i in 0..n {
                let u = it.borrow().login.uris[i].clone();
                let e = adw::EntryRow::builder().title(t("Website (URI)")).text(&u.uri).input_purpose(gtk::InputPurpose::Url).build();
                crate::ui::hint::fits(&e);
                {
                    let it = it.clone();
                    e.connect_changed(move |e| {
                        if let Some(x) = it.borrow_mut().login.uris.get_mut(i) {
                            x.uri = e.text().to_string();
                        }
                    });
                }
                let m = gtk::Button::builder().icon_name("emblem-system-symbolic").tooltip_text(t("Match detection")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                {
                    let it = it.clone();
                    m.connect_clicked(move |b| {
                        let items = match_options()
                            .into_iter()
                            .map(|(k, l)| {
                                let it = it.clone();
                                let cur = it.borrow().login.uris.get(i).and_then(|u| u.match_type).map(|x| x.to_string()).unwrap_or_default();
                                // (Only the one in use has the tick; "" keeps its place free for the others.)
                                Some(MenuItem { icon: if cur == k { "object-select-symbolic" } else { "" }, label: l, danger: false, on: Rc::new(move || {
                                    if let Some(x) = it.borrow_mut().login.uris.get_mut(i) {
                                        x.match_type = k.parse().ok();
                                    }
                                }) })
                            })
                            .collect();
                        popup_menu(b, items);
                    });
                }
                e.add_suffix(&m);
                let del = gtk::Button::builder().icon_name("user-trash-symbolic").tooltip_text(t("Remove")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                {
                    let (it, render) = (it.clone(), render.clone());
                    del.connect_clicked(move |_| {
                        it.borrow_mut().login.uris.remove(i);
                        let r = render.borrow().clone();
                        if let Some(r) = r {
                            glib::idle_add_local_once(move || r());
                        }
                    });
                }
                e.add_suffix(&del);
                lb.append(&e);
            }
            lb.set_visible(n > 0);
        })
    };
    render.replace(Some(draw.clone()));
    // `draw` reaches itself through `render`: let go of it when the screen closes.
    crate::ui::release::on_close(&lb, move || {
        render.take();
    });
    {
        let (it, draw) = (it.clone(), draw.clone());
        add.connect_clicked(move |_| {
            let m = crate::data::prefs::load().default_match;
            it.borrow_mut().login.uris.push(Uri { uri: String::new(), match_type: m });
            draw();
        });
    }
    draw();
    b
}

fn fields_section(it: &Shared) -> gtk::Box {
    let b = vbox(0);
    b.append(&section(t("Custom fields"), &[]));
    let lb = list();
    b.append(&lb);
    let add = gtk::Button::builder().css_classes(["flat"]).halign(gtk::Align::Start).margin_top(6).build();
    add.set_child(Some(&adw::ButtonContent::builder().icon_name("list-add-symbolic").label(t("Add field")).can_shrink(true).build()));
    b.append(&add);
    let render: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
    let draw: Rc<dyn Fn()> = {
        let (lb, it, render) = (lb.clone(), it.clone(), render.clone());
        Rc::new(move || {
            while let Some(c) = lb.first_child() {
                lb.remove(&c);
                crate::ui::release::removed(&c);
            }
            let n = it.borrow().fields.len();
            for i in 0..n {
                let fl = it.borrow().fields[i].clone();
                let name = adw::EntryRow::builder().title(t("Field name")).text(&fl.name).build();
                crate::ui::hint::fits(&name);
                {
                    let it = it.clone();
                    name.connect_changed(move |e| {
                        if let Some(x) = it.borrow_mut().fields.get_mut(i) {
                            x.name = e.text().to_string();
                        }
                    });
                }
                let del = gtk::Button::builder().icon_name("user-trash-symbolic").tooltip_text(t("Remove")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
                {
                    let (it, render) = (it.clone(), render.clone());
                    del.connect_clicked(move |_| {
                        it.borrow_mut().fields.remove(i);
                        let r = render.borrow().clone();
                        if let Some(r) = r {
                            glib::idle_add_local_once(move || r());
                        }
                    });
                }
                name.add_suffix(&del);
                lb.append(&name);
                match fl.kind {
                    1 => {
                        let v = adw::PasswordEntryRow::builder().title(t("Hidden value")).text(&fl.value).build();
                        crate::ui::hint::fits(&v);
                        let it = it.clone();
                        v.connect_changed(move |e| {
                            if let Some(x) = it.borrow_mut().fields.get_mut(i) {
                                x.value = e.text().to_string();
                            }
                        });
                        lb.append(&v);
                    }
                    2 => {
                        let it2 = it.clone();
                        let sw = adw::SwitchRow::builder().title(t("Checked")).active(fl.value == "true").build();
                        sw.connect_active_notify(move |s| {
                            if let Some(x) = it2.borrow_mut().fields.get_mut(i) {
                                x.value = if s.is_active() { "true".into() } else { "false".into() };
                            }
                        });
                        lb.append(&sw);
                    }
                    3 => {
                        let kind = it.borrow().kind;
                        let opts: Vec<(String, String)> = if kind == model::CARD {
                            vec![("300".into(), t("Cardholder name").into()), ("301".into(), t("Expiry month").into()), ("302".into(), t("Expiry year").into()), ("303".into(), t("Security code").into()), ("304".into(), t("Brand").into()), ("305".into(), t("Number").into())]
                        } else {
                            vec![("100".into(), t("Username").into()), ("101".into(), t("Password").into())]
                        };
                        let cur = fl.linked_id.map(|x| x.to_string()).unwrap_or_default();
                        let it2 = it.clone();
                        // An identity's or another app's own link, or none.
                        let name = fl.linked_id.and_then(super::item::linked_name).unwrap_or(if cur.is_empty() { t("Choose") } else { &cur });
                        let c = combo_row(t("Linked to"), &with_stored(opts, &cur, name), &cur, move |k| {
                            if let Some(x) = it2.borrow_mut().fields.get_mut(i) {
                                x.linked_id = k.parse().ok();
                            }
                        });
                        lb.append(&c);
                    }
                    _ => {
                        let v = adw::EntryRow::builder().title(t("Value")).text(&fl.value).build();
                        crate::ui::hint::fits(&v);
                        let it = it.clone();
                        v.connect_changed(move |e| {
                            if let Some(x) = it.borrow_mut().fields.get_mut(i) {
                                x.value = e.text().to_string();
                            }
                        });
                        lb.append(&v);
                    }
                }
            }
            lb.set_visible(n > 0);
        })
    };
    render.replace(Some(draw.clone()));
    // `draw` reaches itself through `render`: let go of it when the screen closes.
    crate::ui::release::on_close(&lb, move || {
        render.take();
    });
    {
        let (it, draw) = (it.clone(), draw.clone());
        add.connect_clicked(move |b| {
            let kind = it.borrow().kind;
            let mut opts = vec![(0u8, t("Text")), (1, t("Hidden")), (2, t("Checkbox"))];
            if kind == model::LOGIN || kind == model::CARD {
                opts.push((3, t("Linked")));
            }
            let items = opts
                .into_iter()
                .map(|(k, l)| {
                    let (it, draw) = (it.clone(), draw.clone());
                    Some(item("list-add-symbolic", l, move || {
                        let linked = if k == 3 { Some(if it.borrow().kind == model::CARD { 300 } else { 100 }) } else { None };
                        it.borrow_mut().fields.push(Field { name: String::new(), value: if k == 2 { "false".into() } else { String::new() }, kind: k, linked_id: linked });
                        draw();
                    }))
                })
                .collect();
            popup_menu(b, items);
        });
    }
    draw();
    b
}

fn ssh_section(it: &Shared) -> gtk::Box {
    let b = vbox(0);
    b.append(&section(t("SSH key"), &[]));
    let tv = gtk::TextView::builder().wrap_mode(gtk::WrapMode::Char).monospace(true).top_margin(12).bottom_margin(12).left_margin(14).right_margin(14).build();
    tv.buffer().set_text(&it.borrow().ssh.private_key);
    tv.set_size_request(-1, 110);
    crate::ui::widgets::follows_cursor(&tv);
    let frame = gtk::Frame::builder().child(&tv).css_classes(["ctrl-card", "flush", "notes-frame"]).build();
    b.append(&label(t("Private key (OpenSSH format)"), &["field-caption"]));
    b.append(&frame);
    let lb = list();
    lb.set_margin_top(10);
    let public = adw::EntryRow::builder().title(t("Public key")).text(&it.borrow().ssh.public_key).build();
    crate::ui::hint::fits(&public);
    let fp = adw::ActionRow::builder().title(t("Fingerprint")).subtitle(glib_escape(&it.borrow().ssh.fingerprint)).build();
    fp.add_css_class("property");
    lb.append(&public);
    lb.append(&fp);
    b.append(&lb);
    {
        let it = it.clone();
        public.connect_changed(move |e| {
            let mut x = it.borrow_mut();
            x.ssh.public_key = e.text().to_string();
            if let Some(f) = vaultcore::bw::ssh::fingerprint_of_public(&x.ssh.public_key) {
                x.ssh.fingerprint = f;
            }
        });
    }
    {
        let (it, public, fp) = (it.clone(), public.clone(), fp.clone());
        tv.buffer().connect_changed(move |buf| {
            let (s, e) = buf.bounds();
            let pk = buf.text(&s, &e, false).to_string();
            let derived = vaultcore::bw::ssh::public_of(&pk);
            it.borrow_mut().ssh.private_key = pk;
            if let Some((p, f)) = derived {
                public.set_text(&p);
                fp.set_subtitle(&glib_escape(&f));
                it.borrow_mut().ssh.fingerprint = f;
            }
        });
    }
    let gen_btn = gtk::Button::builder().css_classes(["flat"]).halign(gtk::Align::Start).margin_top(6).build();
    gen_btn.set_child(Some(&adw::ButtonContent::builder().icon_name("view-refresh-symbolic").label(t("Generate a new Ed25519 key")).build()));
    crate::ui::fit::button(&gen_btn);
    {
        let tv = tv.clone();
        gen_btn.connect_clicked(move |_| {
            let (pem, _, _) = vaultcore::bw::ssh::generate_ed25519();
            tv.buffer().set_text(&pem);
        });
    }
    b.append(&gen_btn);
    b
}

fn type_section(w: &Window, it: &Shared) -> gtk::Box {
    let kind = it.borrow().kind;
    let b = vbox(0);
    match kind {
        model::LOGIN => {
            let (g, lb) = group_box(t("Login credentials"));
            let cur = it.borrow().login.clone();
            let user = entry_row_bound(t("Username"), &cur.username, it, |x, v| x.login.username = v);
            let gen_user = gtk::Button::builder().icon_name("media-playlist-shuffle-symbolic").tooltip_text(t("Generate username")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
            {
                let (w, user) = (w.clone(), user.clone());
                gen_user.connect_clicked(move |_| {
                    let u = user.clone();
                    crate::ui::generator::sheet(&w, "username", move |v| u.set_text(&v));
                });
            }
            user.add_suffix(&gen_user);
            lb.append(&user);
            let pw = password_row_bound(t("Password"), &cur.password, it, |x, v| x.login.password = v);
            let gen_pw = gtk::Button::builder().icon_name("media-playlist-shuffle-symbolic").tooltip_text(t("Generate password")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
            {
                let (w, pw) = (w.clone(), pw.clone());
                gen_pw.connect_clicked(move |_| {
                    let p = pw.clone();
                    let had = !p.text().is_empty();
                    let go = move |p: adw::PasswordEntryRow, w: Window| crate::ui::generator::sheet(&w, "password", move |v| p.set_text(&v));
                    if had {
                        let (p2, w2) = (p.clone(), w.clone());
                        confirm(w.widget(), t("Replace the password?"), Some(t("The current password goes into the password history when you save.")), t("Replace"), false, move || go(p2.clone(), w2.clone()));
                    } else {
                        go(p, w.clone());
                    }
                });
            }
            pw.add_suffix(&gen_pw);
            let check = gtk::Button::builder().icon_name("security-high-symbolic").tooltip_text(t("Check if the password was exposed")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
            {
                let (w, pw) = (w.clone(), pw.clone());
                check.connect_clicked(move |_| crate::ui::health::check_one(&w, pw.text().to_string()));
            }
            pw.add_suffix(&check);
            lb.append(&pw);
            lb.append(&password_row_bound(t("Authenticator key (TOTP)"), &cur.totp, it, |x, v| x.login.totp = v.trim().to_string()));
            b.append(&g);
            b.append(&uris_section(w, it));
        }
        model::CARD => {
            let (g, lb) = group_box(t("Card details"));
            let c = it.borrow().card.clone();
            lb.append(&entry_row_bound(t("Cardholder name"), &c.cardholder_name, it, |x, v| x.card.cardholder_name = v));
            let brands = ["", "Visa", "Mastercard", "Amex", "Discover", "Diners Club", "JCB", "Maestro", "UnionPay", "RuPay", "Other"];
            let opts: Vec<(String, String)> = brands.iter().map(|b| (b.to_string(), if b.is_empty() { t("Choose").to_string() } else if *b == "Other" { t("Other").to_string() } else { b.to_string() })).collect();
            let it2 = it.clone();
            lb.append(&combo_row(t("Brand"), &with_stored(opts, &c.brand, &c.brand), &c.brand, move |k| it2.borrow_mut().card.brand = k.to_string()));
            let num = password_row_bound(t("Number"), &c.number, it, |x, v| x.card.number = v.replace(' ', ""));
            num.set_input_purpose(gtk::InputPurpose::Digits);
            lb.append(&num);
            let months: Vec<(String, String)> = std::iter::once(("".to_string(), t("Choose").to_string())).chain((1..=12).map(|m| (m.to_string(), format!("{m:02}")))).collect();
            let it2 = it.clone();
            lb.append(&combo_row(t("Expiry month"), &with_stored(months, &c.exp_month, &c.exp_month), &c.exp_month, move |k| it2.borrow_mut().card.exp_month = k.to_string()));
            let year = entry_row_bound(t("Expiry year"), &c.exp_year, it, |x, v| x.card.exp_year = v);
            year.set_input_purpose(gtk::InputPurpose::Digits);
            lb.append(&year);
            let code = password_row_bound(t("Security code"), &c.code, it, |x, v| x.card.code = v);
            code.set_input_purpose(gtk::InputPurpose::Digits);
            lb.append(&code);
            b.append(&g);
        }
        model::IDENTITY => {
            let id = it.borrow().identity.clone();
            for (title, keys) in [
                (t("Personal details"), &["title", "firstName", "middleName", "lastName", "username", "company"][..]),
                (t("Identification"), &["ssn", "passportNumber", "licenseNumber"][..]),
                (t("Contact details"), &["email", "phone"][..]),
                (t("Address"), &["address1", "address2", "address3", "city", "state", "postalCode", "country"][..]),
            ] {
                let (g, lb) = group_box(title);
                for k in keys {
                    let key = k.to_string();
                    let r = entry_row_bound(crate::ui::item::identity_title(k), id.get(k), it, move |x, v| {
                        if let Some(f) = x.identity.get_mut(&key) {
                            *f = v;
                        }
                    });
                    if *k == "email" {
                        r.set_input_purpose(gtk::InputPurpose::Email);
                    } else if *k == "phone" {
                        r.set_input_purpose(gtk::InputPurpose::Phone);
                    }
                    lb.append(&r);
                }
                b.append(&g);
            }
        }
        model::SSH_KEY => b.append(&ssh_section(it)),
        model::NOTE => {}
        _ => {
            let (g, lb) = group_box(kind_name(kind));
            let extra = it.borrow().extra.clone();
            for (i, x) in extra.iter().enumerate() {
                let r = entry_row_bound(&crate::ui::item::humanize(&x.key), &x.value, it, move |it, v| {
                    if let Some(e) = it.extra.get_mut(i) {
                        e.value = v;
                    }
                });
                lb.append(&r);
            }
            b.append(&g);
        }
    }
    b
}

/// The editor page. `collection`: preselected for new organisation items.
fn editor(w: &Window, item: Item, collection: Option<String>) -> adw::NavigationPage {
    let original = item.clone();
    let is_new = item.id.is_empty();
    let it: Shared = Rc::new(RefCell::new(item));
    let v = w.vault();
    let (sw, col) = page_column();
    col.set_spacing(2);
    if is_new {
        col.append(&section(t("Type"), &[]));
        let kinds = [model::LOGIN, model::CARD, model::IDENTITY, model::NOTE, model::SSH_KEY];
        let opts: Vec<(String, String)> = kinds.iter().map(|k| (k.to_string(), kind_name(*k).to_string())).collect();
        let lb = list();
        let (w2, it2) = (w.clone(), it.clone());
        let coll2 = collection.clone();
        lb.append(&combo_row(t("Item type"), &opts, &it.borrow().kind.to_string(), move |k| {
            let mut x = it2.borrow().clone();
            x.kind = k.parse().unwrap_or(model::LOGIN);
            if x.kind == it2.borrow().kind {
                return;
            }
            // Rebuild the form for the new type, keeping what's common.
            let page = editor(&w2, x, coll2.clone());
            let w3 = w2.clone();
            glib::idle_add_local_once(move || {
                w3.pop();
                w3.push(&page);
            });
        }));
        col.append(&lb);
    }
    let (g, lb) = group_box(t("Item details"));
    let name = entry_row_bound(t("Name"), &it.borrow().name.clone(), &it, |x, v| x.name = v);
    lb.append(&name);
    let mut folders: Vec<(String, String)> = vec![("".into(), t("No folder").into())];
    folders.extend(v.folders.iter().map(|f| (f.id.clone(), f.name.clone())));
    let it2 = it.clone();
    lb.append(&combo_row(t("Folder"), &folders, it.borrow().folder_id.as_deref().unwrap_or(""), move |k| it2.borrow_mut().folder_id = Some(k.to_string()).filter(|s| !s.is_empty())));
    col.append(&g);
    // Ownership: only for new items (moving an item into an organisation is done in the web vault).
    let chosen_cols: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(collection.clone().into_iter().collect()));
    if is_new && !v.orgs.is_empty() {
        let (g, lb) = group_box(t("Ownership"));
        let mut owners: Vec<(String, String)> = vec![("".into(), t("You (personal vault)").into())];
        owners.extend(v.orgs.iter().filter(|o| o.enabled).map(|o| (o.id.clone(), o.name.clone())));
        let cols_box = list();
        cols_box.set_margin_top(8);
        let fill: Rc<dyn Fn(&str)> = {
            let (cols_box, v, chosen) = (cols_box.clone(), v.clone(), chosen_cols.clone());
            Rc::new(move |org: &str| {
                while let Some(c) = cols_box.first_child() {
                    cols_box.remove(&c);
                    crate::ui::release::removed(&c);
                }
                for c in v.collections.iter().filter(|c| c.org_id == org && !c.read_only) {
                    let cb = gtk::CheckButton::builder().active(chosen.borrow().contains(&c.id)).build();
                    let r = adw::ActionRow::builder().title(glib_escape(&c.name)).build();
                    crate::ui::widgets::activates(&r, &cb);
                    r.add_prefix(&cb);
                    let (chosen, id) = (chosen.clone(), c.id.clone());
                    cb.connect_toggled(move |cb| {
                        let mut ch = chosen.borrow_mut();
                        ch.retain(|x| x != &id);
                        if cb.is_active() {
                            ch.push(id.clone());
                        }
                    });
                    cols_box.append(&r);
                }
                cols_box.set_visible(!org.is_empty());
            })
        };
        let cur_org = it.borrow().org_id.clone().unwrap_or_default();
        let (it2, fill2) = (it.clone(), fill.clone());
        lb.append(&combo_row(t("Owner"), &owners, &cur_org, move |k| {
            it2.borrow_mut().org_id = Some(k.to_string()).filter(|s| !s.is_empty());
            fill2(k);
        }));
        fill(&cur_org);
        g.append(&cols_box);
        col.append(&g);
    }
    col.append(&type_section(w, &it));
    col.append(&notes_view(&it));
    col.append(&fields_section(&it));
    let (g, lb) = group_box(t("Options"));
    let it2 = it.clone();
    lb.append(&switch_row(t("Favourite"), None, Some("starred-symbolic"), it.borrow().favorite, move |on| it2.borrow_mut().favorite = on));
    let it2 = it.clone();
    lb.append(&switch_row(t("Master password re-prompt"), Some(t("Ask for the master password before showing or copying its secrets")), Some("system-lock-screen-symbolic"), it.borrow().reprompt, move |on| it2.borrow_mut().reprompt = on));
    col.append(&g);

    let save = gtk::Button::builder().label(t("Save")).css_classes(["pill-button"]).valign(gtk::Align::Center).build();
    {
        let (w, it, original) = (w.clone(), it.clone(), original.clone());
        // This page's own: gone when it closes.
        let draft = std::sync::Arc::new(vaultcore::bw::session::Draft::default());
        save.connect_clicked(move |b| {
            let mut x = it.borrow().clone();
            if x.name.trim().is_empty() {
                w.toast(t("Give it a name"));
                return;
            }
            x.name = x.name.trim().to_string();
            if x.kind == model::LOGIN {
                x.login.uris.retain(|u| !u.uri.trim().is_empty());
            }
            let cols = chosen_cols.borrow().clone();
            if x.id.is_empty() && x.org_id.is_some() && cols.is_empty() {
                w.toast(t("Pick at least one collection"));
                return;
            }
            model::record_history(&original, &mut x, &vaultcore::bw::api::iso_now());
            let Some(s) = w.session() else { return };
            b.set_sensitive(false);
            let (w, b, draft) = (w.clone(), b.clone(), draft.clone());
            rt::spawn_local(async move {
                let r = rt::run(async move { s.save_item(&x, &cols, &draft).await }).await;
                b.set_sensitive(true);
                match r {
                    Ok(saved) => {
                        w.toast(t(if is_new { n_("Item added") } else { n_("Item saved") }));
                        w.refresh().await;
                        w.pop();
                        if is_new {
                            crate::ui::item::open(&w, &saved.id);
                        }
                    }
                    // What you typed stays on this page.
                    Err(e) => {
                        w.toast(&crate::i18n::failed(t("Couldn't save: {error}"), &e));
                        w.refresh().await;
                    }
                }
            });
        });
    }
    let title = if is_new {
        match it.borrow().kind {
            model::LOGIN => t("New login"),
            model::CARD => t("New card"),
            model::IDENTITY => t("New identity"),
            model::NOTE => t("New secure note"),
            model::SSH_KEY => t("New SSH key"),
            _ => t("New item"),
        }
        .to_string()
    } else {
        t("Edit item").to_string()
    };
    let page = sub_page(&title, "edit", &sw, &[save.upcast_ref()]);
    if is_new {
        glib::idle_add_local_once(move || {
            name.grab_focus();
        });
    }
    page
}

pub fn open_new(w: &Window, item: Item, collection: Option<String>) {
    let mut item = item;
    if let Some(c) = &collection {
        let v = w.vault();
        if let Some(col) = v.collections.iter().find(|x| &x.id == c) {
            item.org_id = Some(col.org_id.clone());
        }
    }
    w.push(&editor(w, item, collection));
}

pub fn open_edit(w: &Window, item: Item) {
    if item.reprompt {
        let (w2, it) = (w.clone(), item.clone());
        crate::ui::lock::reprompt(w, move || w2.push(&editor(&w2, it.clone(), None)));
    } else {
        w.push(&editor(w, item, None));
    }
}

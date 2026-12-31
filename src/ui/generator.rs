// SPDX-License-Identifier: GPL-3.0-only
//! The generator tab (and the same generator as a sheet from the item editor): passwords,
//! passphrases and usernames with every Bitwarden option, the value in a big mono card with copy
//! and regenerate, and the history of this session's values.

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;

use crate::data::prefs;
use crate::i18n::t;
use crate::ui::clip;
use crate::ui::widgets::*;
use vaultcore::bw::generator::{self, Options};
use crate::ui::window::Window;

thread_local! {
    /// What was generated since VaultCtrl started (newest first), forgotten when the vault locks.
    static HISTORY: RefCell<Vec<(String, i64)>> = const { RefCell::new(Vec::new()) };
}

pub fn forget_history() {
    HISTORY.with(|h| h.borrow_mut().clear());
}

fn remember(v: &str) {
    if v.is_empty() {
        return;
    }
    HISTORY.with(|h| {
        let mut h = h.borrow_mut();
        h.retain(|(x, _)| x != v);
        h.insert(0, (v.to_string(), gtk::glib::real_time() / 1_000_000));
        h.truncate(30);
    });
}

fn spin_row(title: &str, min: f64, max: f64, value: u32, on: impl Fn(u32) + 'static) -> adw::SpinRow {
    let r = adw::SpinRow::with_range(min, max, 1.0);
    r.set_title(title);
    whole_or_as_it_was(&r);
    r.set_value(value as f64);
    r.connect_value_notify(move |r| on(r.value() as u32));
    r
}

/// The generator: `forced` keeps it on one kind ("password" or "username" from the editor);
/// `on_use` adds a "Use" button.
fn build(w: &Window, forced: Option<&str>, on_use: Option<Rc<dyn Fn(String)>>) -> gtk::Box {
    let col = vbox(0);
    let opts = Rc::new(RefCell::new({
        let mut o = prefs::load().generator;
        if let Some(k) = forced {
            if k == "username" || o.kind == "username" {
                o.kind = k.to_string();
            }
        }
        o
    }));
    // The value.
    let card = vbox(12);
    card.add_css_class("ctrl-card");
    card.set_margin_top(8);
    let value = gtk::Label::builder().wrap(true).wrap_mode(gtk::pango::WrapMode::Char).xalign(0.0).selectable(true).css_classes(["generated"]).build();
    card.append(&value);
    let buttons = hbox(8);
    buttons.set_halign(gtk::Align::End);
    let regen = gtk::Button::builder().icon_name("view-refresh-symbolic").tooltip_text(t("Generate again")).css_classes(["square-button"]).build();
    let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy")).css_classes(["square-button"]).build();
    buttons.append(&regen);
    buttons.append(&copy);
    card.append(&buttons);
    col.append(&card);
    let generate: Rc<dyn Fn()> = {
        let (opts, value) = (opts.clone(), value.clone());
        Rc::new(move || {
            let o = opts.borrow().clone();
            let v = generator::generate(&o);
            if v.is_empty() {
                value.set_label(if o.kind == "username" && o.username_kind == "plus" { t("Enter your e-mail address below") } else { t("Enter your domain below") });
                value.add_css_class("dim-label");
            } else {
                value.set_label(&v);
                value.remove_css_class("dim-label");
                remember(&v);
            }
        })
    };
    let changed: Rc<dyn Fn()> = {
        let (opts, generate) = (opts.clone(), generate.clone());
        Rc::new(move || {
            let o = opts.borrow().clone();
            prefs::update(|p| p.generator = o);
            generate();
        })
    };
    {
        let g = generate.clone();
        regen.connect_clicked(move |_| {
            crate::app::haptic(crate::haptic::TOUCH);
            g();
        });
        let v = value.clone();
        copy.connect_clicked(move |_| {
            if !v.has_css_class("dim-label") {
                clip::copy(&v.label(), true, t("Copied"));
            }
        });
    }
    if let Some(use_it) = on_use {
        let use_btn = primary(t("Use this"));
        use_btn.set_margin_top(12);
        let v = value.clone();
        use_btn.connect_clicked(move |_| {
            if !v.has_css_class("dim-label") {
                use_it(v.label().to_string());
            }
        });
        col.append(&use_btn);
    }
    // The kind.
    let holder = vbox(0);
    if forced != Some("username") {
        col.append(&section(t("Type"), &[]));
        let cur = opts.borrow().kind.clone();
        let kinds: Vec<(&str, String)> = if forced == Some("password") { vec![("password", t("Password").into()), ("passphrase", t("Passphrase").into())] } else { vec![("password", t("Password").into()), ("passphrase", t("Passphrase").into()), ("username", t("Username").into())] };
        let render: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
        let (opts2, changed2, r2) = (opts.clone(), changed.clone(), render.clone());
        col.append(&segment(&kinds, &cur, move |k| {
            opts2.borrow_mut().kind = k.to_string();
            changed2();
            if let Some(r) = r2.borrow().as_ref() {
                r();
            }
        }));
        let draw = options_drawer(&holder, &opts, &changed);
        render.replace(Some(draw.clone()));
        crate::ui::release::on_close(&holder, move || {
            render.take();
        });
        draw();
    } else {
        let draw = options_drawer(&holder, &opts, &changed);
        draw();
    }
    col.append(&holder);
    generate();
    let _ = w;
    col
}

fn options_drawer(holder: &gtk::Box, opts: &Rc<RefCell<Options>>, changed: &Rc<dyn Fn()>) -> Rc<dyn Fn()> {
    let owner = holder.clone();
    let (holder, opts, changed) = (holder.clone(), opts.clone(), changed.clone());
    let me: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
    let me2 = me.clone();
    let f: Rc<dyn Fn()> = Rc::new(move || {
        clear(&holder);
        let o = opts.borrow().clone();
        holder.append(&section(t("Options"), &[]));
        let lb = list();
        let set = |apply: Box<dyn Fn(&mut Options, u32)>| {
            let (opts, changed) = (opts.clone(), changed.clone());
            move |v: u32| {
                apply(&mut opts.borrow_mut(), v);
                changed();
            }
        };
        let sw = |title: &str, active: bool, apply: Box<dyn Fn(&mut Options, bool)>| {
            let (opts, changed) = (opts.clone(), changed.clone());
            switch_row(title, None, None, active, move |on| {
                apply(&mut opts.borrow_mut(), on);
                changed();
            })
        };
        match o.kind.as_str() {
            "passphrase" => {
                lb.append(&spin_row(t("Number of words"), generator::MIN_WORDS as f64, generator::MAX_WORDS as f64, o.words, set(Box::new(|o, v| o.words = v))));
                let sep = adw::EntryRow::builder().title(t("Word separator")).text(&o.separator).build();
                crate::ui::hint::fits(&sep);
                {
                    let (opts, changed) = (opts.clone(), changed.clone());
                    sep.connect_changed(move |e| {
                        // One character: another one typed, before or after it, takes its place (the field kept what isn't used).
                        let text = e.text();
                        if text.chars().count() > 1 {
                            let old = opts.borrow().separator.clone();
                            let new = text.chars().find(|c| !old.contains(*c)).map(String::from).unwrap_or(old);
                            let e = e.clone();
                            gtk::glib::idle_add_local_once(move || {
                                e.set_text(&new);
                                e.set_position(-1);
                            });
                            return;
                        }
                        opts.borrow_mut().separator = text.to_string();
                        changed();
                    });
                }
                lb.append(&sep);
                lb.append(&sw(t("Capitalise"), o.capitalize, Box::new(|o, v| o.capitalize = v)));
                lb.append(&sw(t("Include number"), o.include_number, Box::new(|o, v| o.include_number = v)));
            }
            "username" => {
                let kinds = vec![("word".to_string(), t("Random word").to_string()), ("plus".into(), t("Plus-addressed e-mail").into()), ("catchall".into(), t("Catch-all e-mail").into())];
                let (opts2, changed2, me3) = (opts.clone(), changed.clone(), me2.clone());
                let r = choice_row(&holder, t("Username type"), Some("user-info-symbolic"), kinds, &o.username_kind, move |k| {
                    opts2.borrow_mut().username_kind = k.to_string();
                    changed2();
                    let r = me3.borrow().clone();
                    if let Some(r) = r {
                        gtk::glib::idle_add_local_once(move || r());
                    }
                });
                lb.append(&r);
                match o.username_kind.as_str() {
                    "plus" => {
                        let e = adw::EntryRow::builder().title(t("E-mail address")).text(&o.email).input_purpose(gtk::InputPurpose::Email).build();
                        crate::ui::hint::fits(&e);
                        let (opts, changed) = (opts.clone(), changed.clone());
                        e.connect_changed(move |e| {
                            opts.borrow_mut().email = e.text().to_string();
                            changed();
                        });
                        lb.append(&e);
                    }
                    "catchall" => {
                        let e = adw::EntryRow::builder().title(t("Domain name")).text(&o.domain).input_purpose(gtk::InputPurpose::Url).build();
                        crate::ui::hint::fits(&e);
                        let (opts, changed) = (opts.clone(), changed.clone());
                        e.connect_changed(move |e| {
                            opts.borrow_mut().domain = e.text().to_string();
                            changed();
                        });
                        lb.append(&e);
                    }
                    _ => {
                        lb.append(&sw(t("Capitalise"), o.username_capitalize, Box::new(|o, v| o.username_capitalize = v)));
                        lb.append(&sw(t("Include number"), o.username_number, Box::new(|o, v| o.username_number = v)));
                    }
                }
            }
            _ => {
                lb.append(&spin_row(t("Length"), generator::MIN_LENGTH as f64, generator::MAX_LENGTH as f64, o.length, set(Box::new(|o, v| o.length = v))));
                lb.append(&sw("A-Z", o.upper, Box::new(|o, v| o.upper = v)));
                lb.append(&sw("a-z", o.lower, Box::new(|o, v| o.lower = v)));
                lb.append(&sw("0-9", o.numbers, Box::new(|o, v| o.numbers = v)));
                lb.append(&sw("!@#$%^&*", o.special, Box::new(|o, v| o.special = v)));
                lb.append(&spin_row(t("Minimum numbers"), 0.0, 9.0, o.min_numbers, set(Box::new(|o, v| o.min_numbers = v))));
                lb.append(&spin_row(t("Minimum special"), 0.0, 9.0, o.min_special, set(Box::new(|o, v| o.min_special = v))));
                lb.append(&sw(t("Avoid ambiguous characters"), o.avoid_ambiguous, Box::new(|o, v| o.avoid_ambiguous = v)));
            }
        }
        holder.append(&lb);
    });
    me.replace(Some(f.clone()));
    // `f` reaches itself through `me`: let go of it when the screen closes.
    crate::ui::release::on_close(&owner, move || {
        me.take();
    });
    f
}

fn history_sheet(w: &Window) {
    let col = vbox(12);
    col.set_margin_start(20);
    col.set_margin_end(20);
    col.set_margin_bottom(20);
    let items = HISTORY.with(|h| h.borrow().clone());
    if items.is_empty() {
        col.append(&message_view("document-open-recent-symbolic", t("Nothing generated yet"), Some(t("What you generate shows here until the vault locks."))));
    } else {
        let lb = list();
        for (v, when) in items {
            let r = adw::ActionRow::builder().title(glib_escape(&v)).subtitle(crate::ui::widgets::when(when)).build();
            r.add_css_class("mono-title");
            let b = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
            b.connect_clicked(move |_| clip::copy(&v, true, t("Copied")));
            r.add_suffix(&b);
            lb.append(&r);
        }
        col.append(&lb);
        let clear_btn = secondary(t("Clear history"));
        let col2 = col.clone();
        clear_btn.connect_clicked(move |b| {
            forget_history();
            b.set_sensitive(false);
            col2.set_sensitive(false);
        });
        col.append(&clear_btn);
    }
    crate::ui::widgets::sheet(w.widget(), t("Generator history"), &col);
}

pub fn view(w: &Window) -> gtk::ScrolledWindow {
    let (sw, col) = page_column();
    let head = hbox(8);
    head.set_margin_top(4);
    let hist = square("document-open-recent-symbolic", t("Generator history"));
    {
        let w = w.clone();
        hist.connect_clicked(move |_| history_sheet(&w));
    }
    head.append(&crate::ui::widgets::page_title(t("Generator"), Some(hist.upcast_ref())));
    head.append(&hist);
    col.append(&head);
    col.append(&build(w, None, None));
    sw
}

/// The generator as a sheet; "Use this" hands the value to `on_use` and closes it.
pub fn sheet(w: &Window, kind: &str, on_use: impl Fn(String) + 'static) {
    let holder: Rc<RefCell<Option<adw::Dialog>>> = Rc::new(RefCell::new(None));
    let h2 = holder.clone();
    let use_it: Rc<dyn Fn(String)> = Rc::new(move |v| {
        on_use(v);
        if let Some(d) = h2.borrow().as_ref() {
            d.close();
        }
    });
    let content = build(w, Some(kind), Some(use_it));
    content.set_margin_start(20);
    content.set_margin_end(20);
    content.set_margin_bottom(20);
    let d = crate::ui::widgets::sheet(w.widget(), if kind == "username" { t("Generate username") } else { t("Generate password") }, &content);
    holder.replace(Some(d));
}

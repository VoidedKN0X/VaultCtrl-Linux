// SPDX-License-Identifier: GPL-3.0-only
//! Send (Bitwarden Send): share a text or a file through an end-to-end encrypted link that deletes
//! itself. The list, a new text or file Send with Bitwarden's options (deletion date, expiry, maximum
//! views, password, hide text, hide my e-mail, notes, disable), editing, removing the password,
//! deleting, and copying the link (the key is in the link's #fragment, never sent to the server).

use std::cell::RefCell;
use std::rc::Rc;

use adw::prelude::*;
use gtk::gio;

use crate::i18n::{f, n_, plural, t};
use crate::rt;
use crate::ui::clip;
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};
use vaultcore::bw::api::{iso, now, parse_iso};
use vaultcore::bw::model::Send;

fn link(w: &Window, s: &Send) -> String {
    w.session().map(|x| x.send_link(s)).unwrap_or_default()
}

fn status(s: &Send) -> Vec<(&'static str, bool)> {
    let mut v = vec![];
    let t_now = now();
    if s.disabled {
        v.push((t("Disabled"), true));
    }
    if s.expiration.as_deref().and_then(parse_iso).is_some_and(|e| e < t_now) {
        v.push((t("Expired"), true));
    }
    if s.max_access.is_some_and(|m| s.access_count >= m) {
        v.push((t("Maximum views reached"), true));
    }
    if s.has_password {
        v.push((t("Password"), false));
    }
    v
}

fn send_row(w: &Window, s: &Send) -> adw::ActionRow {
    let r = adw::ActionRow::builder().title(glib_escape(&s.name)).activatable(true).title_lines(1).subtitle_lines(2).build();
    r.add_prefix(&tile(if s.kind == 1 { "mail-attachment-symbolic" } else { "text-x-generic-symbolic" }));
    let del = parse_iso(&s.deletion).map(|d| crate::ui::widgets::when(d)).unwrap_or_default();
    let mut sub = f("Deletes {date}", &[("date", &del)]);
    for (st, _) in status(s) {
        sub.push_str(" · ");
        sub.push_str(st);
    }
    r.set_subtitle(&glib_escape(&sub));
    let copy = gtk::Button::builder().icon_name("insert-link-symbolic").tooltip_text(t("Copy link")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
    {
        let (w, s) = (w.clone(), s.clone());
        copy.connect_clicked(move |_| clip::copy(&link(&w, &s), false, t("Link copied")));
    }
    r.add_suffix(&copy);
    let (w2, id) = (w.clone(), s.id.clone());
    r.connect_activated(move |_| open(&w2, &id));
    r
}

pub fn view(w: &Window) -> gtk::ScrolledWindow {
    let (sw, col) = page_column();
    let head = hbox(8);
    head.set_margin_top(4);
    let add = gtk::Button::builder().css_classes(["pill-button"]).valign(gtk::Align::Center).build();
    add.set_child(Some(&adw::ButtonContent::builder().icon_name("list-add-symbolic").label(t("New")).can_shrink(true).build()));
    {
        let w = w.clone();
        add.connect_clicked(move |b| {
            let (w1, w2) = (w.clone(), w.clone());
            popup_menu(b, vec![Some(item("text-x-generic-symbolic", t("Text"), move || editor(&w1, new_send(0)))), Some(item("mail-attachment-symbolic", t("File"), move || editor(&w2, new_send(1))))]);
        });
    }
    head.append(&crate::ui::widgets::page_title(t("Send"), Some(add.upcast_ref())));
    head.append(&add);
    col.append(&head);
    col.append(&label(t("Share a text or a file through an end-to-end encrypted link that deletes itself."), &["dim-label"]));
    let holder = vbox(0);
    col.append(&holder);
    let render: Rc<dyn Fn()> = {
        let (w, holder) = (w.clone(), holder.clone());
        Rc::new(move || {
            clear(&holder);
            let v = w.vault();
            if v.sends.is_empty() {
                holder.append(&message_view("document-send-symbolic", t("No Sends yet"), Some(t("Tap New to share a text or a file."))));
                return;
            }
            for (title, kind) in [(t("Text"), 0u8), (t("File"), 1)] {
                let these: Vec<&Send> = v.sends.iter().filter(|s| s.kind == kind).collect();
                if these.is_empty() {
                    continue;
                }
                holder.append(&section(&format!("{title} · {}", these.len()), &[]));
                let lb = list();
                for s in these {
                    lb.append(&send_row(&w, s));
                }
                holder.append(&lb);
            }
        })
    };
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
    sw
}

fn new_send(kind: u8) -> Send {
    let mut s = Send::default();
    s.kind = kind;
    s.deletion = iso(now() + 7 * 86400);
    s
}

fn run(w: &Window, msg: &'static str, pop: bool, fut: impl std::future::Future<Output = anyhow::Result<()>> + Send2 + 'static) {
    let w = w.clone();
    rt::spawn_local(async move {
        match rt::run(fut).await {
            Ok(()) => {
                w.toast(t(msg));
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

/// `std::marker::Send` under another name (this module has a `Send` type of its own).
trait Send2: std::marker::Send {}
impl<T: std::marker::Send> Send2 for T {}

/// One Send: its link and details, edit, remove the password, delete.
pub fn open(w: &Window, id: &str) {
    let Some(s) = w.vault().sends.iter().find(|x| x.id == id).cloned() else { return };
    let (sw, col) = page_column();
    col.set_spacing(4);
    build(w, &s, &col);
    // (What it is now, not what it was when the page opened: a second edit put the values of before back.)
    let now = {
        let (w, id) = (w.clone(), s.id.clone());
        move || w.vault().sends.iter().find(|x| x.id == id).cloned()
    };
    let edit = square("document-edit-symbolic", t("Edit"));
    {
        let (w, now) = (w.clone(), now.clone());
        edit.connect_clicked(move |_| {
            if let Some(s) = now() {
                editor(&w, s);
            }
        });
    }
    let more = square("view-more-symbolic", t("More"));
    {
        let w = w.clone();
        more.connect_clicked(move |b| {
            let Some(s) = now() else { return };
            let mut items = vec![];
            if s.has_password {
                let (w2, s2) = (w.clone(), s.clone());
                items.push(Some(item("changes-prevent-symbolic", t("Remove password"), move || {
                    let Some(ses) = w2.session() else { return };
                    let s3 = s2.clone();
                    run(&w2, n_("Password removed"), false, async move { ses.save_send(&s3, None, None, &Default::default()).await.map(|_| ()) });
                })));
            }
            let (w2, id) = (w.clone(), s.id.clone());
            items.push(Some(danger_item("user-trash-symbolic", t("Delete"), move || {
                let (w3, id2) = (w2.clone(), id.clone());
                confirm(w2.widget(), t("Delete this Send?"), Some(t("The link stops working.")), t("Delete"), true, move || {
                    let Some(ses) = w3.session() else { return };
                    let id3 = id2.clone();
                    run(&w3, n_("Send deleted"), true, async move { ses.delete_send(&id3).await });
                });
            })));
            popup_menu(b, items);
        });
    }
    let page = sub_page(t("Send"), "send", &sw, &[edit.upcast_ref(), more.upcast_ref()]);
    let (weak, w2, id) = (col.downgrade(), w.clone(), s.id.clone());
    w.subscribe(&col, move |c| {
        let Some(col) = weak.upgrade() else { return false };
        if *c != Changed::Vault {
            return true;
        }
        if let Some(s) = w2.vault().sends.iter().find(|x| x.id == id) {
            clear(&col);
            build(&w2, s, &col);
        } else if col.root().is_some() && w2.unlocked() {
            if w2.nav().visible_page().and_then(|p| p.tag()).as_deref() == Some("send") {
                w2.pop();
            }
            return false;
        }
        true
    });
    w.push(&page);
}

fn build(w: &Window, s: &Send, col: &gtk::Box) {
    col.append(&label(&s.name, &["title-2"]));
    let chips = hbox(6);
    for (st, warn) in status(s) {
        let l = gtk::Label::builder().label(st).css_classes(["ctrl-chip"]).build();
        if warn {
            l.add_css_class("warn");
        }
        chips.append(&l);
    }
    col.append(&chips);
    let lk = link(w, s);
    let lb = list();
    let lr = adw::ActionRow::builder().title(t("Link")).subtitle(glib_escape(&lk)).subtitle_selectable(true).build();
    lr.add_css_class("property");
    let copy = gtk::Button::builder().icon_name("edit-copy-symbolic").tooltip_text(t("Copy link")).css_classes(["flat", "circular"]).valign(gtk::Align::Center).build();
    {
        let lk = lk.clone();
        copy.connect_clicked(move |_| clip::copy(&lk, false, t("Link copied")));
    }
    lr.add_suffix(&copy);
    lb.append(&lr);
    if s.kind == 0 {
        let tr = adw::ActionRow::builder().title(t("Text")).subtitle(glib_escape(&s.text)).subtitle_selectable(true).build();
        tr.add_css_class("property");
        lb.append(&tr);
    } else {
        lb.append(&row(Some("mail-attachment-symbolic"), &s.file_name, Some(&s.file_size)));
    }
    col.append(&section(t("Send"), &[]));
    col.append(&lb);
    let det = list();
    det.append(&row(Some("user-trash-symbolic"), t("Deletion date"), Some(&date(&s.deletion))));
    det.append(&row(Some("alarm-symbolic"), t("Expiration date"), Some(&s.expiration.as_deref().map(date).unwrap_or_else(|| t("Never").into()))));
    let views = match s.max_access {
        Some(m) => f("{count} of {max}", &[("count", &s.access_count), ("max", &m)]),
        None => plural(s.access_count, "{n} view", "{n} views", &[]),
    };
    det.append(&row(Some("view-reveal-symbolic"), t("Views"), Some(&views)));
    if !s.notes.is_empty() {
        det.append(&row(Some("text-x-generic-symbolic"), t("Private notes"), Some(&s.notes)));
    }
    col.append(&section(t("Details"), &[]));
    col.append(&det);
}

const DAYS: [(i64, &str); 7] = [(3600, n_("1 hour")), (86400, n_("1 day")), (2 * 86400, n_("2 days")), (3 * 86400, n_("3 days")), (7 * 86400, n_("7 days")), (14 * 86400, n_("14 days")), (30 * 86400, n_("30 days"))];

fn editor(w: &Window, s: Send) {
    let is_new = s.id.is_empty();
    let st = Rc::new(RefCell::new(s));
    let file: Rc<RefCell<Option<(String, Vec<u8>)>>> = Rc::new(RefCell::new(None));
    let password = Rc::new(RefCell::new(String::new()));
    let (sw, col) = page_column();
    col.set_spacing(2);
    let kind = st.borrow().kind;
    col.append(&section(t("Send"), &[]));
    let lb = list();
    let name = adw::EntryRow::builder().title(t("Name")).text(&st.borrow().name).build();
    crate::ui::hint::fits(&name);
    {
        let st = st.clone();
        name.connect_changed(move |e| st.borrow_mut().name = e.text().to_string());
    }
    lb.append(&name);
    col.append(&lb);
    if kind == 0 {
        col.append(&section(t("Text"), &[]));
        let tv = gtk::TextView::builder().wrap_mode(gtk::WrapMode::WordChar).top_margin(12).bottom_margin(12).left_margin(14).right_margin(14).build();
        tv.buffer().set_text(&st.borrow().text);
        tv.set_size_request(-1, 120);
        crate::ui::widgets::follows_cursor(&tv);
        {
            let st = st.clone();
            tv.buffer().connect_changed(move |b| {
                let (s, e) = b.bounds();
                st.borrow_mut().text = b.text(&s, &e, false).to_string();
            });
        }
        col.append(&gtk::Frame::builder().child(&tv).css_classes(["ctrl-card", "flush", "notes-frame"]).build());
        let l2 = list();
        l2.set_margin_top(8);
        let st2 = st.clone();
        l2.append(&switch_row(t("Hide the text by default"), Some(t("Recipients tap to show it")), Some("view-conceal-symbolic"), st.borrow().hidden, move |on| st2.borrow_mut().hidden = on));
        col.append(&l2);
    } else if is_new {
        col.append(&section(t("File"), &[]));
        let l2 = list();
        let pick = row(Some("mail-attachment-symbolic"), t("Choose a file"), Some(t("At most 100 MB")));
        pick.set_activatable(true);
        {
            let (w, file, pick, st) = (w.clone(), file.clone(), pick.clone(), st.clone());
            pick.clone().connect_activated(move |_| {
                crate::ui::lock::expect_return();
                let d = gtk::FileDialog::builder().title(t("Choose a file")).modal(true).build();
                let (w2, file, pick, st, at) = (w.clone(), file.clone(), pick.clone(), st.clone(), crate::ui::lock::locks());
                d.open(Some(w.widget()), gio::Cancellable::NONE, move |r| {
                    let Some(path) = r.ok().and_then(|f| f.path()) else { return };
                    if w2.locked_since(at) {
                        return;
                    }
                    match std::fs::metadata(&path) {
                        Ok(m) if m.len() > 100 * 1024 * 1024 => {
                            w2.toast(t("Files can be at most 100 MB"));
                            return;
                        }
                        Err(_) => return,
                        _ => {}
                    }
                    let Ok(data) = std::fs::read(&path) else { return };
                    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    pick.set_title(&glib_escape(&name));
                    pick.set_subtitle(&bytes(data.len() as u64));
                    if st.borrow().name.is_empty() {
                        st.borrow_mut().name = name.clone();
                    }
                    file.replace(Some((name, data)));
                });
            });
        }
        l2.append(&pick);
        col.append(&l2);
    }
    col.append(&section(t("Options"), &[]));
    let ol = list();
    let cur_del = parse_iso(&st.borrow().deletion).map(|d| d - now()).unwrap_or(7 * 86400);
    let del_opts: Vec<(String, String)> = DAYS.iter().map(|(s, l)| (s.to_string(), t(l).to_string())).collect();
    let del_sel = DAYS.iter().min_by_key(|(s, _)| (s - cur_del).abs()).map(|(s, _)| s.to_string()).unwrap_or_default();
    {
        let st = st.clone();
        ol.append(&choice_row(w.widget(), t("Deletion date"), Some("user-trash-symbolic"), del_opts, if is_new { "604800" } else { &del_sel }, move |k| {
            st.borrow_mut().deletion = iso(now() + k.parse::<i64>().unwrap_or(604800));
        }));
    }
    // (The date it has now is a choice too: its row said nothing.)
    let had = st.borrow().expiration.clone().filter(|_| !is_new);
    let mut exp_opts: Vec<(String, String)> = had.iter().map(|d| ("keep".into(), if large_text() { date(d) } else { date(d).replace(' ', "\u{a0}").replace(",\u{a0}", ", ") })).collect();
    exp_opts.push(("0".into(), t("Never").into()));
    exp_opts.extend(DAYS.iter().map(|(s, l)| (s.to_string(), t(l).to_string())));
    {
        let st = st.clone();
        ol.append(&choice_row(w.widget(), t("Expiration date"), Some("alarm-symbolic"), exp_opts, if had.is_some() { "keep" } else { "0" }, move |k| {
            let secs = k.parse::<i64>().unwrap_or(0);
            st.borrow_mut().expiration = if k == "keep" { had.clone() } else if secs > 0 { Some(iso(now() + secs)) } else { None };
        }));
    }
    // (As far as on Android, and never below the limit it has now.)
    let max = adw::SpinRow::with_range(0.0, st.borrow().max_access.unwrap_or(0).max(999_999) as f64, 1.0);
    max.set_title(t("Maximum views"));
    max.set_subtitle(t("0: no limit"));
    let views = says_range(&max);
    max.set_value(st.borrow().max_access.unwrap_or(0) as f64);
    {
        let st = st.clone();
        max.connect_value_notify(move |r| st.borrow_mut().max_access = Some(r.value() as i64).filter(|v| *v > 0));
    }
    ol.append(&max);
    let pw = adw::PasswordEntryRow::builder().title(if st.borrow().has_password { t("New password (empty: keep it)") } else { t("Password (optional)") }).build();
    crate::ui::hint::fits(&pw);
    {
        let password = password.clone();
        pw.connect_changed(move |e| {
            password.replace(e.text().to_string());
        });
    }
    ol.append(&pw);
    let notes = adw::EntryRow::builder().title(t("Private notes")).text(&st.borrow().notes).build();
    crate::ui::hint::fits(&notes);
    {
        let st = st.clone();
        notes.connect_changed(move |e| st.borrow_mut().notes = e.text().to_string());
    }
    ol.append(&notes);
    {
        let st2 = st.clone();
        ol.append(&switch_row(t("Hide my e-mail address"), None, Some("mail-unread-symbolic"), st.borrow().hide_email, move |on| st2.borrow_mut().hide_email = on));
        let st2 = st.clone();
        ol.append(&switch_row(t("Disable this Send"), Some(t("Nobody can open it until you turn this off")), Some("changes-prevent-symbolic"), st.borrow().disabled, move |on| st2.borrow_mut().disabled = on));
    }
    col.append(&ol);
    let save = gtk::Button::builder().label(t("Save")).css_classes(["pill-button"]).valign(gtk::Align::Center).build();
    {
        let (w, st, file, password) = (w.clone(), st.clone(), file.clone(), password.clone());
        // This page's own: gone when it closes.
        let draft = std::sync::Arc::new(vaultcore::bw::session::Draft::default());
        save.connect_clicked(move |b| {
            // (A number still being typed counts.)
            let Some(n) = views.number() else { return views.correct() };
            st.borrow_mut().max_access = Some(n as i64).filter(|v| *v > 0);
            let s = st.borrow().clone();
            if s.name.trim().is_empty() {
                w.toast(t("Give it a name"));
                return;
            }
            if s.kind == 1 && s.id.is_empty() && file.borrow().is_none() {
                w.toast(t("Choose a file"));
                return;
            }
            let Some(ses) = w.session() else { return };
            // (A copy: after a failed upload the chosen file is still there for another try.)
            let picked = file.borrow().clone();
            let p = password.borrow().clone();
            // "" keeps an existing password; a new one replaces it.
            let pw_arg = if p.is_empty() { if s.has_password { Some(String::new()) } else { None } } else { Some(p) };
            b.set_sensitive(false);
            let (w, b, draft) = (w.clone(), b.clone(), draft.clone());
            rt::spawn_local(async move {
                let ses2 = ses.clone();
                let r = rt::run(async move { ses2.save_send(&s, picked, pw_arg.as_deref(), &draft).await }).await;
                b.set_sensitive(true);
                match r {
                    Ok(saved) => {
                        clip::copy(&ses.send_link(&saved), false, t("Send saved. Link copied"));
                        w.refresh().await;
                        w.pop();
                    }
                    Err(e) => {
                        w.toast(&crate::i18n::failed(t("Couldn't save: {error}"), &e));
                        w.refresh().await;
                    }
                }
            });
        });
    }
    let title = if is_new { if kind == 0 { t("New text Send") } else { t("New file Send") } } else { t("Edit Send") };
    w.push(&sub_page(title, "send-edit", &sw, &[save.upcast_ref()]));
}

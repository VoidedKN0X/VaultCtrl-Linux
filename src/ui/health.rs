// SPDX-License-Identifier: GPL-3.0-only
//! Vault health (Bitwarden's reports): weak, reused and exposed passwords, and websites on plain
//! http://. Exposed passwords are checked with Have I Been Pwned only when you ask, with
//! k-anonymity: just the first 5 characters of each password's SHA-1 leave the phone.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use adw::prelude::*;

use crate::i18n::{f, plural, t};
use crate::rt;
use crate::ui::vault::item_row;
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};
use vaultcore::bw::health;
use vaultcore::bw::model::Item;

thread_local! {
    /// Item id → times seen in breaches, from the last check (forgotten when the vault locks).
    static EXPOSED: RefCell<Option<HashMap<String, u64>>> = const { RefCell::new(None) };
}

pub fn forget() {
    EXPOSED.with(|e| e.replace(None));
}

/// Checks one password (from the editor) and says what Have I Been Pwned knows.
pub fn check_one(w: &Window, password: String) {
    if password.is_empty() {
        return;
    }
    let Some(s) = w.session() else { return };
    let w = w.clone();
    w.toast(t("Checking…"));
    rt::spawn_local(async move {
        let r = rt::run(async move { health::pwned_count(s.api.http(), &password).await }).await;
        match r {
            Ok(0) => w.toast(t("This password wasn't found in known data breaches")),
            Ok(n) => w.toast(&plural(n as i64, "This password was exposed {n} time in data breaches. Change it.", "This password was exposed {n} times in data breaches. Change it.", &[])),
            Err(e) => w.toast(&f("Couldn't check: {error}", &[("error", &crate::i18n::err(&e))])),
        }
    });
}

fn report_page(w: &Window, title: &str, ids: Vec<(String, String)>) -> adw::NavigationPage {
    let (sw, col) = page_column();
    let v = w.vault();
    if ids.is_empty() {
        col.append(&message_view("security-high-symbolic", t("Nothing to fix here"), None));
    } else {
        let lb = list();
        for (id, why) in &ids {
            if let Some(it) = v.items.iter().find(|i| &i.id == id) {
                let r = item_row(w, it);
                r.set_subtitle(&glib_escape(why));
                r.set_subtitle_lines(0);
                lb.append(&r);
            }
        }
        col.append(&lb);
    }
    sub_page(title, "report", &sw, &[])
}

fn summary_row(title: &str, sub: &str, icon_name: &str, n: Option<usize>, on: impl Fn() + 'static) -> adw::ActionRow {
    let r = row(Some(icon_name), title, Some(sub));
    let l = gtk::Label::builder().label(n.map(|n| n.to_string()).unwrap_or_else(|| "—".into())).css_classes(["health-count"]).build();
    if n.is_some_and(|n| n > 0) {
        l.add_css_class("bad");
    }
    r.add_suffix(&l);
    r.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    r.set_activatable(true);
    r.connect_activated(move |_| on());
    r
}

pub fn page(w: &Window) -> adw::NavigationPage {
    let (sw, col) = page_column();
    col.append(&label(t("How strong the passwords in your vault are, which are used more than once, and which showed up in data breaches."), &["dim-label"]));
    let holder = vbox(0);
    col.append(&holder);
    let render: Rc<dyn Fn()> = {
        let (w, holder) = (w.clone(), holder.clone());
        Rc::new(move || {
            clear(&holder);
            let v = w.vault();
            let weak = health::weak_items(&v.items, &v.email);
            let reused = health::reused_items(&v.items);
            let unsecured = health::unsecured_items(&v.items);
            let exposed = EXPOSED.with(|e| e.borrow().clone());
            holder.append(&section(t("Reports"), &[]));
            let lb = list();
            {
                let (w, weak) = (w.clone(), weak.clone());
                lb.append(&summary_row(t("Weak passwords"), t("Easy to guess"), "security-low-symbolic", Some(weak.len()), move || {
                    let ids = weak.iter().map(|(id, s)| (id.clone(), match s { 0 => t("Very weak").to_string(), 1 => t("Weak").to_string(), _ => t("Could be stronger").to_string() })).collect();
                    w.push(&report_page(&w, t("Weak passwords"), ids));
                }));
            }
            {
                let (w, reused) = (w.clone(), reused.clone());
                lb.append(&summary_row(t("Reused passwords"), t("Used for more than one login"), "edit-copy-symbolic", Some(reused.len()), move || {
                    let ids = reused.iter().map(|(id, n)| (id.clone(), plural(*n as i64, "Used {n} time", "Used {n} times", &[]))).collect();
                    w.push(&report_page(&w, t("Reused passwords"), ids));
                }));
            }
            {
                let (w, ex) = (w.clone(), exposed.clone());
                lb.append(&summary_row(t("Exposed passwords"), if exposed.is_some() { t("Found in known data breaches") } else { t("Not checked yet") }, "dialog-warning-symbolic", exposed.as_ref().map(|e| e.len()), move || {
                    let ids = ex.as_ref().map(|e| e.iter().map(|(id, n)| (id.clone(), plural(*n as i64, "Exposed {n} time", "Exposed {n} times", &[]))).collect()).unwrap_or_default();
                    w.push(&report_page(&w, t("Exposed passwords"), ids));
                }));
            }
            {
                let (w, un) = (w.clone(), unsecured.clone());
                lb.append(&summary_row(t("Unsecured websites"), t("Websites on http:// instead of https://"), "web-browser-symbolic", Some(unsecured.len()), move || {
                    let ids = un.iter().map(|id| (id.clone(), t("Uses http://").to_string())).collect();
                    w.push(&report_page(&w, t("Unsecured websites"), ids));
                }));
            }
            holder.append(&lb);
            let check = wide_button("security-high-symbolic", t("Check for exposed passwords"), true, {
                let w = w.clone();
                move || check_all(&w)
            });
            check.set_margin_top(18);
            holder.append(&check);
            holder.append(&label(t("Uses Have I Been Pwned: only the first 5 characters of each password's SHA-1 hash are sent, never the password."), &["caption", "dim-label"]));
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
    sub_page(t("Vault health"), "health", &sw, &[])
}

fn check_all(w: &Window) {
    let Some(s) = w.session() else { return };
    let v = w.vault();
    let items: Vec<Item> = v.items.iter().filter(|i| i.kind == vaultcore::bw::model::LOGIN && i.deleted.is_none() && !i.login.password.is_empty()).cloned().collect();
    w.toast(&plural(items.len() as i64, "Checking {n} password…", "Checking {n} passwords…", &[]));
    let w = w.clone();
    rt::spawn_local(async move {
        let r = rt::run(async move {
            let mut by_pw: HashMap<String, u64> = HashMap::new();
            let mut out = HashMap::new();
            for it in &items {
                let n = match by_pw.get(&it.login.password) {
                    Some(n) => *n,
                    None => {
                        let n = health::pwned_count(s.api.http(), &it.login.password).await?;
                        by_pw.insert(it.login.password.clone(), n);
                        n
                    }
                };
                if n > 0 {
                    out.insert(it.id.clone(), n);
                }
            }
            Ok::<_, anyhow::Error>(out)
        })
        .await;
        match r {
            Ok(m) => {
                let n = m.len();
                EXPOSED.with(|e| e.replace(Some(m)));
                w.changed(Changed::Vault);
                w.toast(&if n == 0 { t("No exposed passwords found").to_string() } else { plural(n as i64, "{n} exposed password found", "{n} exposed passwords found", &[]) });
            }
            Err(e) => w.toast(&f("Couldn't check: {error}", &[("error", &crate::i18n::err(&e))])),
        }
    });
}

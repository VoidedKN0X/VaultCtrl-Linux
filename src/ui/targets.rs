// SPDX-License-Identifier: GPL-3.0-only
//! Opening screens by name: for the command line and .desktop actions ("tab:generator", "new:1"),
//! after unlocking, and for checking screens on a device:
//!
//!   VAULTCTRL_TAB=vault|send|generator|settings
//!   VAULTCTRL_PAGE=you|health|folders|codes|trash|quick|item:<name>|edit:<name>|new:<type>|send:<name>|send-new|list:<type>|lock|settings-end
//!
//! Test instances (VAULTCTRL_TEST=1) only, to reach screens without typing:
//!   VAULTCTRL_TEST_LOGIN="https://127.0.0.1:PORT|e-mail|master password"   log in at start
//!   VAULTCTRL_TEST_UNLOCK="master password"                                 unlock at start

use std::sync::Arc;

use adw::prelude::*;
use gtk::glib;
use zeroize::Zeroizing;

use crate::rt;
use crate::ui::window::Window;
use vaultcore::bw::api::Login;
use vaultcore::bw::model::Item;
use vaultcore::bw::session::{Pending, Session};

pub fn open_target(w: &Window, target: &str) {
    let v = w.vault();
    let by_name = |n: &str| v.items.iter().find(|i| i.name == n).map(|i| i.id.clone());
    match target {
        t if t.starts_with("tab:") => {
            w.nav().pop_to_tag("home");
            crate::ui::home::select_tab(&t[4..]);
        }
        t if t.starts_with("new:") => crate::ui::edit::open_new(w, Item::new(t[4..].parse().unwrap_or(1)), None),
        t if t.starts_with("item:") => {
            if let Some(id) = by_name(&t[5..]) {
                crate::ui::item::open(w, &id);
            }
        }
        t if t.starts_with("edit:") => {
            if let Some(it) = by_name(&t[5..]).and_then(|id| w.item(&id)) {
                crate::ui::edit::open_edit(w, it);
            }
        }
        t if t.starts_with("list:") => {
            let k: u8 = t[5..].parse().unwrap_or(1);
            w.push(&crate::ui::vault::list_page(w, crate::ui::vault::kind_plural(k), crate::ui::vault::Filter::Kind(k)));
        }
        t if t.starts_with("send:") => {
            if let Some(s) = v.sends.iter().find(|s| s.name == t[5..]) {
                crate::ui::send::open(w, &s.id);
            }
        }
        "send-new" => {
            crate::ui::home::select_tab("send");
        }
        // Test builds: "pin:147258" turns PIN unlock on (kept after a restart) without the dialog.
        #[cfg(feature = "testhooks")]
        t if t.starts_with("pin:") => crate::ui::lock::enable_pin(w, Zeroizing::new(t[4..].to_string()), true, |ok| eprintln!("VAULTCTRL-TEST pin set: {ok}")),
        #[cfg(feature = "testhooks")]
        "toast" => w.toast("A message that is long enough to wrap over two lines"),
        "you" => w.push(&crate::ui::you::page(w)),
        "health" => w.push(&crate::ui::health::page(w)),
        "folders" => w.push(&crate::ui::folders::page(w)),
        "codes" => w.push(&crate::ui::vault::codes_page(w)),
        "trash" => w.push(&crate::ui::vault::list_page(w, crate::i18n::t("Trash"), crate::ui::vault::Filter::Trash)),
        "quick" => crate::ui::quick::open(w),
        "lock" => w.lock(),
        #[cfg(feature = "testhooks")]
        _ if target.starts_with("restore:") => crate::ui::settings::restore_file(w, &target[8..]),
        "settings-end" | "settings-middle" => {
            crate::ui::home::select_tab("settings");
            let end = target == "settings-end";
            let w2 = w.clone();
            glib::timeout_add_local_once(std::time::Duration::from_millis(600), move || scroll(&w2, end));
        }
        _ => {}
    }
}

fn scroll(w: &Window, end: bool) {
    let mut stack = vec![w.nav().clone().upcast::<gtk::Widget>()];
    while let Some(x) = stack.pop() {
        if let Ok(s) = x.clone().downcast::<gtk::ScrolledWindow>() {
            if s.is_mapped() && s.vadjustment().upper() > s.vadjustment().page_size() + 10.0 {
                let a = s.vadjustment();
                a.set_value(if end { a.upper() } else { a.upper() * 0.45 });
                return;
            }
        }
        let mut c = x.first_child();
        while let Some(ch) = c {
            c = ch.next_sibling();
            stack.push(ch);
        }
    }
}

fn open_pages(w: &Window) {
    if let Ok(p) = crate::hook!("VAULTCTRL_PAGE") {
        let w = w.clone();
        glib::timeout_add_local_once(std::time::Duration::from_millis(900), move || {
            for part in p.split(',') {
                open_target(&w, part);
            }
        });
    }
}

/// Runs once at start.
pub fn run(w: &Window) {
    thread_local! {
        static DONE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    if DONE.with(|d| d.replace(true)) {
        return;
    }
    // Long runs and large text (VAULTCTRL_TEST_SOAK, VAULTCTRL_TEST_FONT / CTRL_FONT_SCALE).
    #[cfg(feature = "testhooks")]
    {
        let mut steps: Vec<crate::ui::soak::Step> = vec![];
        for t in ["tab:vault", "new:1", "tab:send", "edit:GitHub", "tab:generator", "new:3", "tab:settings", "new:4", "you", "health", "folders", "codes", "trash", "quick", "item:GitHub", "list:1", "item:Steam", "settings-end", "new:2", "new:5"] {
            let w = w.clone();
            steps.push((t, std::rc::Rc::new(move || open_target(&w, t))));
        }
        crate::ui::soak::start(w.widget(), "VAULTCTRL_TEST_SOAK", "VAULTCTRL_TEST_FONT", steps);
    }
    if crate::test_mode() {
        if let (Ok(spec), false) = (crate::hook!("VAULTCTRL_TEST_LOGIN"), w.session().is_some()) {
            let parts: Vec<String> = spec.splitn(3, '|').map(str::to_string).collect();
            if parts.len() == 3 {
                let w = w.clone();
                rt::spawn_local(async move {
                    let (base, email, pw) = (parts[0].clone(), parts[1].clone(), Zeroizing::new(parts[2].clone()));
                    let r = rt::run(async move {
                        let p = Pending::start("self", &base, "00000000-0000-4000-8000-00000000c7e5", "VaultCtrl test", &email, pw).await?;
                        let r = p.login(None, None).await?;
                        Ok::<_, anyhow::Error>((p, r))
                    })
                    .await;
                    match r {
                        Ok((p, Login::Ok(ok))) => match Session::from_login(&p, ok, Arc::new(crate::data::store::Sealed::new())) {
                            Ok(s) => {
                                w.set_session(Some(Arc::new(s)));
                                crate::ui::lock::logged_in(&w);
                                open_pages(&w);
                            }
                            Err(e) => eprintln!("VAULTCTRL-TEST login: {e:#}"),
                        },
                        Ok(_) => eprintln!("VAULTCTRL-TEST login needs more steps"),
                        Err(e) => eprintln!("VAULTCTRL-TEST login: {e:#}"),
                    }
                });
                return;
            }
        }
        if let (Ok(pw), true) = (crate::hook!("VAULTCTRL_TEST_UNLOCK"), w.session().is_some() && !w.unlocked()) {
            let w2 = w.clone();
            crate::ui::lock::unlock_password(w, Zeroizing::new(pw), move |e| {
                if let Some(e) = e {
                    eprintln!("VAULTCTRL-TEST unlock: {e}");
                }
                open_pages(&w2);
            });
            return;
        }
    }
    open_pages(w);
}

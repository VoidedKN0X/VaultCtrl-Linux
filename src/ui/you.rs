// SPDX-License-Identifier: GPL-3.0-only
//! You (YouScreen.kt), opened from the profile square: the account, the way into Settings and the
//! vault's tools, the About section every Ctrl app ends with, and Support at the bottom.

use adw::prelude::*;

use crate::i18n::{f, t};
use crate::ui::widgets::*;
use crate::ui::window::Window;

const SPONSOR_URL: &str = "https://github.com/sponsors/VoidedKN0X";
const REPO_URL: &str = "https://github.com/VoidedKN0X/VaultCtrl-Linux";
const ISSUES_URL: &str = "https://github.com/VoidedKN0X/VaultCtrl-Linux/issues";
const LICENCE_URL: &str = "https://www.gnu.org/licenses/gpl-3.0.html";

pub fn page(w: &Window) -> adw::NavigationPage {
    let (sw, col) = page_column();
    col.append(&section(t("Profile"), &[]));
    let a = w.session().map(|s| s.account()).unwrap_or_default();
    let card = hbox(16);
    card.set_margin_top(4);
    card.set_margin_bottom(10);
    card.set_margin_start(4);
    let tile = gtk::Box::builder().css_classes(["avatar-tile"]).hexpand(false).valign(gtk::Align::Center).build();
    let initial = a.email.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "V".into());
    tile.append(&gtk::Label::builder().label(initial).css_classes(["avatar-initials"]).hexpand(true).build());
    card.append(&tile);
    let who = vbox(4);
    who.set_valign(gtk::Align::Center);
    who.append(&gtk::Label::builder().label(if a.name.is_empty() { a.email.clone() } else { a.name.clone() }).xalign(0.0).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).css_classes(["title-2"]).build());
    let host = url::Url::parse(&a.urls.vault).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    let v = w.vault();
    let items = v.items.iter().filter(|i| i.deleted.is_none()).count();
    who.append(&label(&[a.email.clone(), host, crate::i18n::plural(items as i64, "{n} item", "{n} items", &[])].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" · "), &["mono", "dim-label"]));
    card.append(&who);
    col.append(&card);

    let g = group(Some(t("Vault")), None);
    let w2 = w.clone();
    g.add(&nav_row(t("Vault health"), Some(t("Weak, reused and exposed passwords")), Some("security-high-symbolic"), move || w2.push(&crate::ui::health::page(&w2))));
    let w2 = w.clone();
    g.add(&nav_row(t("Folders"), None, Some("folder-symbolic"), move || w2.push(&crate::ui::folders::page(&w2))));
    let w2 = w.clone();
    g.add(&action_row(t("Quick search"), Some(t("Find an item and copy what you need")), Some("system-search-symbolic"), move || crate::ui::quick::open(&w2)));
    let w2 = w.clone();
    g.add(&action_row(t("Lock now"), None, Some("system-lock-screen-symbolic"), move || w2.lock()));
    col.append(&g);

    let g = group(Some(t("App")), None);
    let w2 = w.clone();
    g.add(&nav_row(t("Settings"), Some(t("Security, vault, appearance and backup")), Some("emblem-system-symbolic"), move || {
        w2.pop();
        crate::ui::home::select_tab("settings");
    }));
    col.append(&g);

    let g = group(Some(t("About")), None);
    let w2 = w.clone();
    g.add(&nav_row(t("Report a bug"), Some(t("Found a problem or have an idea? Open an issue on GitHub")), Some("dialog-warning-symbolic"), move || open_uri(w2.widget(), ISSUES_URL)));
    let w2 = w.clone();
    g.add(&nav_row(t("Source code"), Some("github.com/VoidedKN0X/VaultCtrl-Linux"), Some("utilities-terminal-symbolic"), move || open_uri(w2.widget(), REPO_URL)));
    let w2 = w.clone();
    let lic = action_row(t("Licence"), Some(t("GNU General Public License v3.0")), Some("x-office-document-symbolic"), move || open_uri(w2.widget(), LICENCE_URL));
    lic.add_suffix(&gtk::Label::builder().label("GPL-3.0").css_classes(["mono", "dim-label"]).build());
    g.add(&lic);
    col.append(&g);

    let foot = vbox(12);
    foot.set_margin_top(18);
    let w2 = w.clone();
    foot.append(&wide_button("starred-symbolic", t("Support VaultCtrl"), true, move || open_uri(w2.widget(), SPONSOR_URL)));
    foot.append(&gtk::Label::builder().label(t("VaultCtrl is free and open source. Sponsor development on GitHub")).justify(gtk::Justification::Center).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).css_classes(["dim-label", "caption"]).build());
    foot.append(&gtk::Label::builder().label(t("GOOGLE-FREE · TELEMETRY-FREE · ARM64")).justify(gtk::Justification::Center).wrap(true).css_classes(["footer-badges"]).build());
    foot.append(&gtk::Label::builder().label(f("VaultCtrl {version} · VKNXWorks", &[("version", &env!("CARGO_PKG_VERSION"))])).justify(gtk::Justification::Center).wrap(true).css_classes(["mono", "dim-label"]).build());
    col.append(&foot);
    sub_page(t("You"), "you", &sw, &[])
}

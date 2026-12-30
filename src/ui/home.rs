// SPDX-License-Identifier: GPL-3.0-only
//! Vault, Send, Generator and Settings on the floating tab bar (the Bitwarden apps' four tabs), in
//! the Ctrl Tonal look: the "VaultCtrl" wordmark at the top with sync and the profile square, the
//! pill tab bar at the bottom.

use std::cell::RefCell;

use adw::prelude::*;

use crate::i18n::t;
use crate::ui::widgets::*;
use crate::ui::window::{Changed, Window};

thread_local! {
    static STACK: RefCell<Option<adw::ViewStack>> = const { RefCell::new(None) };
}

/// The floating tab bar (CtrlBottomBar): a pill only as wide as its tabs, the selected tab a soft
/// accent pill with its icon and name, the others just their icon.
fn tab_bar(stack: &adw::ViewStack, tabs: &[(&'static str, &'static str, &'static str)]) -> gtk::Box {
    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 2);
    bar.add_css_class("ctrl-tabbar");
    bar.set_halign(gtk::Align::Center);
    bar.set_valign(gtk::Align::End);
    let mut parts: Vec<(&'static str, gtk::Button, gtk::Image, gtk::Label)> = vec![];
    for (name, title, icon_name) in tabs {
        let img = gtk::Image::from_icon_name(icon_name);
        // Shortens (…) before the floating bar gets wider than the screen (large text, long translations).
        let label = gtk::Label::builder().label(*title).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["ctrl-tab-label"]).build();
        let inner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        inner.set_halign(gtk::Align::Center);
        inner.append(&img);
        inner.append(&label);
        let b = gtk::Button::builder().child(&inner).css_classes(["ctrl-tab"]).tooltip_text(*title).build();
        b.update_property(&[gtk::accessible::Property::Label(title)]);
        let (st, n) = (stack.clone(), *name);
        b.connect_clicked(move |_| {
            if st.visible_child_name().as_deref() != Some(n) {
                crate::app::haptic(crate::haptic::TOUCH);
            } else if let Some(page) = st.visible_child() {
                // The tab you are on: back to the top of its list.
                to_top(&page);
            }
            st.set_visible_child_name(n);
        });
        bar.append(&b);
        crate::ui::widgets::tab_fits(&bar, &label);
        parts.push((name, b, img, label));
    }
    let update = move |st: &adw::ViewStack| {
        let cur = st.visible_child_name();
        for (name, b, img, label) in &parts {
            let sel = cur.as_deref() == Some(*name);
            if sel {
                b.add_css_class("selected");
            } else {
                b.remove_css_class("selected");
            }
            img.set_pixel_size(if sel { 18 } else { 20 });
            label.set_visible(sel);
            b.set_has_tooltip(!sel);
        }
    };
    update(stack);
    stack.connect_visible_child_name_notify(update);
    bar
}

/// The name of the tab that shows.
pub fn tab_name() -> Option<gtk::glib::GString> {
    STACK.with(|s| s.borrow().as_ref().and_then(|st| st.visible_child_name()))
}

pub fn select_tab(name: &str) {
    // Not borrowed while switching: the tab's notify handlers run at once.
    if let Some(st) = STACK.with(|s| s.borrow().clone()) {
        st.set_visible_child_name(name);
    }
}

/// The square with the account's initial, opening You.
pub fn profile_button(w: &Window) -> gtk::Button {
    let email = w.session().map(|s| s.account().email).unwrap_or_default();
    let initial = email.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "V".into());
    let b = gtk::Button::builder().css_classes(["profile-button"]).valign(gtk::Align::Center).tooltip_text(t("You")).build();
    // (Else a screen reader says only the initials.)
    b.update_property(&[gtk::accessible::Property::Label(t("You"))]);
    b.set_child(Some(&gtk::Label::builder().label(initial).css_classes(["profile-initial"]).build()));
    let w = w.clone();
    b.connect_clicked(move |_| w.push(&crate::ui::you::page(&w)));
    b
}

/// The sync square: spins while syncing.
fn sync_button(w: &Window) -> gtk::Button {
    let b = square("view-refresh-symbolic", t("Sync"));
    {
        let w = w.clone();
        b.connect_clicked(move |_| w.sync(false));
    }
    let weak = b.downgrade();
    let w2 = w.clone();
    w.subscribe(&b, move |c| {
        let Some(b) = weak.upgrade() else { return false };
        if *c == Changed::Syncing {
            b.set_sensitive(!w2.i().syncing.get());
        }
        true
    });
    b
}

/// A main tab: the wordmark on the left, `actions` on the right, then the content.
fn tab(content: &impl IsA<gtk::Widget>, actions: &[&gtk::Widget]) -> adw::ToolbarView {
    let hb = adw::HeaderBar::builder().show_title(false).css_classes(["home-top"]).build();
    hb.pack_start(&gtk::Label::builder().label("VaultCtrl").css_classes(["wordmark"]).build());
    for a in actions.iter().rev() {
        hb.pack_end(*a);
    }
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&hb);
    tv.set_content(Some(content));
    tv
}

pub fn page(w: &Window) -> adw::NavigationPage {
    let stack = adw::ViewStack::new();
    // (Else a title too long for one tab at large text makes all four wider than the screen.)
    stack.set_hhomogeneous(false);
    stack.set_vhomogeneous(false);
    let vault_actions = hbox(8);
    vault_actions.append(&sync_button(w));
    vault_actions.append(&profile_button(w));
    let send_actions = hbox(8);
    send_actions.append(&profile_button(w));
    let gen_actions = hbox(8);
    gen_actions.append(&profile_button(w));
    let set_actions = hbox(8);
    set_actions.append(&profile_button(w));
    stack.add_titled(&tab(&crate::ui::vault::view(w), &[vault_actions.upcast_ref()]), Some("vault"), t("Vault"));
    stack.add_titled(&tab(&crate::ui::send::view(w), &[send_actions.upcast_ref()]), Some("send"), t("Send"));
    stack.add_titled(&tab(&crate::ui::generator::view(w), &[gen_actions.upcast_ref()]), Some("generator"), t("Generator"));
    stack.add_titled(&tab(&crate::ui::settings::view(w), &[set_actions.upcast_ref()]), Some("settings"), t("Settings"));
    let bar = tab_bar(&stack, &[("vault", t("Vault"), "vaultctrl-vault-symbolic"), ("send", t("Send"), "document-send-symbolic"), ("generator", t("Generator"), "media-playlist-shuffle-symbolic"), ("settings", t("Settings"), "emblem-system-symbolic")]);
    let overlay = gtk::Overlay::new();
    overlay.set_child(Some(&stack));
    // The page scrolls on under the bar, blurred (blurbar.rs, like Android's blur behind CtrlBottomBar).
    let bar_blur = crate::ui::blurbar::BlurBar::new(&bar, &stack, 999.0, false);
    bar_blur.set_halign(gtk::Align::Center);
    bar_blur.set_valign(gtk::Align::End);
    overlay.add_overlay(&bar_blur);
    crate::ui::room::bar(w.widget(), &bar_blur);
    // VAULTCTRL_TEST_FRAMES=<s> (test builds): measures scrolling under the bar.
    #[cfg(feature = "testhooks")]
    crate::ui::frametest::schedule(&stack, "VAULTCTRL_TEST_FRAMES");
    STACK.with(|s| s.replace(Some(stack.clone())));
    // For checking screens on a device: VAULTCTRL_TAB=vault|send|generator|settings.
    if let Ok(t) = crate::hook!("VAULTCTRL_TAB") {
        stack.set_visible_child_name(&t);
    }
    adw::NavigationPage::builder().title("VaultCtrl").tag("home").child(&overlay).build()
}

/// Scrolls the tab's main list back to its top (a tap on the tab that is already open): the first
/// scrolled list on screen under `page` that isn't at its top. Animated over a quarter of a second;
/// at once when animations are off or the way is long. At the top already: nothing happens.
fn to_top(page: &gtk::Widget) {
    use adw::prelude::*;
    let mut queue = std::collections::VecDeque::from([page.clone()]);
    while let Some(w) = queue.pop_front() {
        if !w.is_mapped() {
            continue;
        }
        if let Some(sc) = w.downcast_ref::<gtk::ScrolledWindow>() {
            let adj = sc.vadjustment();
            let from = adj.value();
            if from > adj.lower() {
                let animate = gtk::Settings::default().is_none_or(|s| s.is_gtk_enable_animations()) && from - adj.lower() < 20.0 * adj.page_size().max(1.0);
                if animate {
                    let (a2, to) = (adj.clone(), adj.lower());
                    let target = adw::CallbackAnimationTarget::new(move |v| a2.set_value(v));
                    adw::TimedAnimation::builder().widget(sc).value_from(from).value_to(to).duration(250).easing(adw::Easing::EaseOutCubic).target(&target).build().play();
                } else {
                    adj.set_value(adj.lower());
                }
                return;
            }
        }
        let mut c = w.first_child();
        while let Some(x) = c {
            c = x.next_sibling();
            queue.push_back(x);
        }
    }
}

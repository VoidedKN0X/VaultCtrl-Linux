// SPDX-License-Identifier: GPL-3.0-only
//! The Ctrl building blocks (CtrlComponents.kt, SettingsKit.kt) as GTK widgets.

use adw::prelude::*;

use std::rc::Rc;

use gtk::glib;

use crate::i18n::t;

/// Mono, upper-case section label ("NEARBY DEVICES"), with optional widgets at the end.
pub fn section(text: &str, trailing: &[&gtk::Widget]) -> gtk::Box {
    let b = gtk::Box::builder().spacing(6).margin_start(16).margin_end(4).margin_top(18).margin_bottom(8).build();
    let l = gtk::Label::builder().label(text.to_uppercase()).xalign(0.0).hexpand(true).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).css_classes(["ctrl-label"]).build();
    b.append(&l);
    for w in trailing {
        b.append(*w);
    }
    b
}

/// A list inside a card (rows get the Ctrl dividers).
pub fn list() -> gtk::ListBox {
    gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).css_classes(["boxed-list"]).build()
}

/// The 36dp rounded tile with an icon.
pub fn tile(icon: &str) -> gtk::Image {
    let i = gtk::Image::from_icon_name(icon);
    i.add_css_class("row-tile");
    i.set_valign(gtk::Align::Center);
    i
}

/// A row with a tile, title and subtitle.
pub fn row(icon: Option<&str>, title: &str, subtitle: Option<&str>) -> adw::ActionRow {
    let r = adw::ActionRow::builder().title(glib_escape(title)).build();
    if let Some(s) = subtitle.filter(|s| !s.is_empty()) {
        r.set_subtitle(&glib_escape(s));
    }
    if let Some(i) = icon {
        r.add_prefix(&tile(i));
    }
    r
}

pub fn glib_escape(s: &str) -> String {
    gtk::glib::markup_escape_text(s).to_string()
}

/// A 44dp rounded-square bar button.
pub fn square(icon: &str, tooltip: &str) -> gtk::Button {
    gtk::Button::builder().icon_name(icon).tooltip_text(tooltip).css_classes(["square-button"]).valign(gtk::Align::Center).build()
}


pub fn primary(label: &str) -> gtk::Button {
    // A long label (a translation, large text) wraps instead of running past the screen.
    gtk::Button::builder().child(&gtk::Label::builder().label(label).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).justify(gtk::Justification::Center).build()).css_classes(["accent-button"]).build()
}

pub fn secondary(label: &str) -> gtk::Button {
    // A long label (a translation, large text) wraps instead of running past the screen.
    gtk::Button::builder().child(&gtk::Label::builder().label(label).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).justify(gtk::Justification::Center).build()).css_classes(["outline-button"]).build()
}

/// Smaller letters when the widest word of `l` is wider than `room`.
pub fn word_fits(l: &gtk::Label, room: i32) {
    l.set_attributes(None);
    l.set_wrap_mode(gtk::pango::WrapMode::Word);
    let mut scale = 1.0;
    for _ in 0..3 {
        let word = l.measure(gtk::Orientation::Horizontal, -1).0;
        if word <= room || room <= 0 {
            break;
        }
        scale = f64::max(scale * room as f64 / word as f64 * 0.98, 0.65);
        let small = gtk::pango::AttrList::new();
        small.insert(gtk::pango::AttrFloat::new_scale(scale));
        l.set_attributes(Some(&small));
    }
    l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
}

/// The name in the tab bar's pill: smaller letters when the bar, with the icons beside it, would be wider than the window.
pub fn tab_fits(bar: &gtk::Box, name: &gtk::Label) {
    let bar = bar.downgrade();
    crate::ui::fit::when_sized(name, move |l, width| {
        let Some(bar) = bar.upgrade() else { return };
        l.set_attributes(None);
        l.set_ellipsize(gtk::pango::EllipsizeMode::None);
        let wide = |w: &gtk::Widget| w.measure(gtk::Orientation::Horizontal, -1).0;
        word_fits(l, width - 16 - (wide(bar.upcast_ref()) - wide(l.upcast_ref())));
        l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    });
}

/// A row of pill buttons, one of them chosen (Quick save, send mode).
pub fn segment(options: &[(&str, String)], selected: &str, on_pick: impl Fn(&str) + 'static) -> gtk::Box {
    // Each part as wide as its name needs and the rest shared out: with equal widths "Wachtwoordzin"
    // and "Gebruikersnaam" were cut although "Wachtwoord" next to them had room to spare.
    let b = gtk::Box::builder().homogeneous(false).spacing(4).css_classes(["ctrl-segment"]).build();
    let dpi = gtk::Settings::default().map_or(98304, |s| s.gtk_xft_dpi()).max(98304);
    if options.iter().map(|(_, l)| l.chars().count()).sum::<usize>() as i32 > 34 * 98304 / dpi {
        if dpi > 98304 {
            // Large text: one below the other; side by side their letters got too small to read.
            b.set_orientation(gtk::Orientation::Vertical);
            b.add_css_class("below");
        } else if options.len() >= 3 {
            // Three long names (Dutch, French) don't fit a phone's width at the usual size: a little smaller
            // then, instead of two of them cut off with "…".
            b.add_css_class("tight");
        }
    }
    let on_pick = std::rc::Rc::new(on_pick);
    let mut first: Option<gtk::ToggleButton> = None;
    for (key, label) in options {
        // Labels shrink with an ellipsis, so long translations never widen the screen.
        let l = gtk::Label::builder().label(label.as_str()).ellipsize(gtk::pango::EllipsizeMode::End).width_chars(3).build();
        let tb = gtk::ToggleButton::builder().child(&l).active(*key == selected).hexpand(true).css_classes(["seg"]).tooltip_text(label.as_str()).build();
        if let Some(f) = &first {
            tb.set_group(Some(f));
        } else {
            first = Some(tb.clone());
        }
        let (k, on_pick) = (key.to_string(), on_pick.clone());
        tb.connect_toggled(move |tb| {
            if tb.is_active() {
                crate::app::haptic(crate::haptic::TOUCH);
                on_pick(&k);
            }
        });
        b.append(&tb);
    }
    b
}


/// A scrolled, centred column for a page's content, with room under the floating bar.
pub fn page_column() -> (gtk::ScrolledWindow, gtk::Box) {
    let col = gtk::Box::builder().orientation(gtk::Orientation::Vertical).margin_start(20).margin_end(20).margin_bottom(94).build();
    let clamp = adw::Clamp::builder().maximum_size(640).child(&col).build();
    let sw = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&clamp).build();
    (sw, col)
}

/// Up to three lines at large text, two else, then "…". A word that alone is wider than the room gets smaller letters first,
/// and breaks only when they'd be too small.
fn fit_title(l: &gtk::Label, room: i32) {
    use gtk::pango::{AttrFloat, AttrList, EllipsizeMode, WrapMode};
    l.set_attributes(None);
    if room <= 0 {
        return;
    }
    l.set_lines(if gtk::Settings::default().is_some_and(|s| s.gtk_xft_dpi() > 98304) { 3 } else { 2 });
    l.set_ellipsize(EllipsizeMode::None);
    l.set_wrap_mode(WrapMode::Word);
    let mut scale = 1.0;
    for _ in 0..3 {
        let word = l.measure(gtk::Orientation::Horizontal, -1).0;
        if word <= room {
            break;
        }
        scale = f64::max(scale * room as f64 / word as f64 * 0.98, 0.65);
        let small = AttrList::new();
        small.insert(AttrFloat::new_scale(scale));
        l.set_attributes(Some(&small));
    }
    l.set_wrap_mode(WrapMode::WordChar);
    l.set_ellipsize(EllipsizeMode::End);
}

/// The title of a top bar keeps to the room that the bar's buttons leave ([fit_title]).
pub fn title_fits(title: &gtk::Label, bar: &adw::HeaderBar) {
    // (The bar's own padding, and the gaps between what stands in it.)
    fn beside(l: &gtk::Label, bar: &adw::HeaderBar) -> i32 {
        fn walk(w: &gtk::Widget, title: &gtk::Widget) -> i32 {
            if w == title || !w.is_visible() {
                return 0;
            }
            if w.is::<gtk::Button>() || w.is::<gtk::MenuButton>() {
                return w.measure(gtk::Orientation::Horizontal, -1).1 + 7;
            }
            let (mut sum, mut c) = (0, w.first_child());
            while let Some(x) = c {
                sum += walk(&x, title);
                c = x.next_sibling();
            }
            sum
        }
        walk(bar.upcast_ref(), l.upcast_ref()) + 52
    }
    let b = bar.downgrade();
    let again = move |l: &gtk::Label, width: i32| {
        if let Some(b) = b.upgrade().filter(|_| width > 0) {
            fit_title(l, width - beside(l, &b));
        }
    };
    let b2 = again.clone();
    crate::ui::fit::when_sized(title, move |l, width| again(l, width));
    title.connect_label_notify(move |l| {
        if l.is_mapped() {
            b2(l, l.root().map_or(0, |r| r.width()));
        }
    });
}

/// A text button takes two lines when there is no room for one (large text), in the middle.
pub fn two_lines(b: &gtk::Button) {
    crate::ui::fit::button(b);
    if let Some(l) = b.child().and_downcast::<gtk::Label>() {
        l.set_justify(gtk::Justification::Center);
    }
}

/// The big title of a tab. `beside`: the button next to it.
pub fn page_title(text: &str, beside: Option<&gtk::Widget>) -> gtk::Label {
    // (Wraps from the start: a tab that wasn't opened yet asks for its whole width too, and made the others wider than the screen.)
    let l = gtk::Label::builder().label(text).css_classes(["page-title"]).xalign(0.0).hexpand(true).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).natural_wrap_mode(gtk::NaturalWrapMode::None).build();
    let beside = beside.map(|b| b.downgrade());
    // (The margins of the page and of the title; the gap before the button.)
    crate::ui::fit::when_sized(&l, move |l, width| fit_title(l, width - 46 - beside.as_ref().and_then(|b| b.upgrade()).map_or(0, |b| b.measure(gtk::Orientation::Horizontal, -1).1 + 8)));
    l
}

/// Text at more than 1.4 times the size.
pub fn large_text() -> bool {
    gtk::Settings::default().is_some_and(|s| s.gtk_xft_dpi() > 98304 * 14 / 10)
}

/// `end` at the end of row `r`; with large text below its words: beside it these had room for a few letters only.
pub fn add_end(r: &adw::ActionRow, end: &impl IsA<gtk::Widget>) {
    let mut c = r.child().filter(|_| large_text()).and_then(|b| b.first_child());
    while let Some(x) = c {
        c = x.next_sibling();
        if let Some(words) = x.downcast_ref::<gtk::Box>().filter(|x| x.has_css_class("title")) {
            end.set_halign(gtk::Align::Start);
            end.set_margin_top(4);
            words.append(end);
            return;
        }
    }
    r.add_suffix(end);
}

/// A sub screen's top bar (CtrlBackBar, as in FilesCtrl): a 44 square back button, then the title in
/// bold on the left with an optional mono subtitle under it, and actions on the right.
pub fn back_bar(title: &str, subtitle: Option<&str>, actions: &[&gtk::Widget]) -> (adw::HeaderBar, gtk::Label, gtk::Label) {
    let hb = adw::HeaderBar::builder().show_back_button(false).show_start_title_buttons(false).show_end_title_buttons(false).css_classes(["ctrl-backbar"]).build();
    hb.set_title_widget(Some(&gtk::Box::new(gtk::Orientation::Horizontal, 0)));
    let back = gtk::Button::builder().icon_name("go-previous-symbolic").tooltip_text(t("Back")).css_classes(["square-button"]).valign(gtk::Align::Center).action_name("navigation.pop").build();
    hb.pack_start(&back);
    // A title that doesn't fit next to the buttons goes on two lines instead of being cut off.
    let tl = gtk::Label::builder().label(title).xalign(0.0).max_width_chars(26 * 98304 / gtk::Settings::default().map_or(98304, |s| s.gtk_xft_dpi()).max(98304)).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).natural_wrap_mode(gtk::NaturalWrapMode::None).lines(if gtk::Settings::default().is_some_and(|s| s.gtk_xft_dpi() > 98304) { 3 } else { 2 }).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["back-title"]).build();
    let sl = gtk::Label::builder().label(subtitle.unwrap_or("")).visible(subtitle.is_some_and(|s| !s.is_empty())).xalign(0.0).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["back-sub"]).build();
    let tb = gtk::Box::new(gtk::Orientation::Vertical, 0);
    tb.set_valign(gtk::Align::Center);
    tb.append(&tl);
    tb.append(&sl);
    hb.pack_start(&super::title_slot::Slot::around(&tb));
    for a in actions.iter().rev() {
        // (Large text: "Save" in smaller letters, it left the title no room for a whole word.)
        if let Some(l) = a.first_child().and_downcast::<gtk::Label>().filter(|_| large_text()) {
            let small = gtk::pango::AttrList::new();
            small.insert(gtk::pango::AttrFloat::new_scale(0.7));
            l.set_attributes(Some(&small));
        }
        hb.pack_end(*a);
    }
    title_fits(&tl, &hb);
    (hb, tl, sl)
}

/// A sub screen: the back bar over `content`.
pub fn sub_page(title: &str, tag: &str, content: &impl IsA<gtk::Widget>, actions: &[&gtk::Widget]) -> adw::NavigationPage {
    sub_page_with(title, None, tag, content, actions).0
}

pub fn sub_page_with(title: &str, subtitle: Option<&str>, tag: &str, content: &impl IsA<gtk::Widget>, actions: &[&gtk::Widget]) -> (adw::NavigationPage, gtk::Label, gtk::Label) {
    let (hb, tl, sub) = back_bar(title, subtitle, actions);
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&hb);
    tv.set_content(Some(content));
    let page = adw::NavigationPage::builder().title(title).child(&tv).build();
    // Only the tags something looks up: a tag stays taken while its page closes, so reopening a
    // tagged page quickly would be refused.
    if matches!(tag, "item" | "send" | "copy") {
        page.set_tag(Some(tag));
    }
    (page, tl, sub)
}

/// The buttons of a question show their whole text, on two lines when it's long in large text.
pub fn whole_buttons(w: &gtk::Widget) {
    if let Some(l) = w.downcast_ref::<gtk::Button>().and_then(|b| b.child()).and_downcast::<gtk::Label>() {
        l.set_ellipsize(gtk::pango::EllipsizeMode::None);
        l.set_wrap(true);
        l.set_justify(gtk::Justification::Center);
        // (The dialog counts with one line: the room for a second one is asked for when its width is known.)
        l.add_tick_callback(|l, _| {
            if l.width() == 0 {
                return gtk::glib::ControlFlow::Continue;
            }
            l.set_height_request(-1); // (what was asked for a longer text)
            l.set_height_request(l.measure(gtk::Orientation::Vertical, l.width()).1);
            gtk::glib::ControlFlow::Break
        });
        return;
    }
    let mut c = w.first_child();
    while let Some(ch) = c {
        whole_buttons(&ch);
        c = ch.next_sibling();
    }
}

/// Asks before doing something that can't be undone.
pub fn confirm(parent: &impl IsA<gtk::Widget>, title: &str, body: Option<&str>, action: &str, destructive: bool, then: impl Fn() + 'static) {
    let d = adw::AlertDialog::new(Some(title), body);
    d.connect_map(|d| whole_buttons(d.upcast_ref()));
    d.add_responses(&[("cancel", t("Cancel")), ("ok", action)]);
    d.set_response_appearance("ok", if destructive { adw::ResponseAppearance::Destructive } else { adw::ResponseAppearance::Suggested });
    d.set_default_response(Some("cancel"));
    d.connect_response(None, move |_, r| {
        if r == "ok" {
            then();
        }
    });
    d.present(Some(parent));
}

pub fn bytes(n: u64) -> String {
    // GLib follows the C library here, which has no comma for our languages on the phone.
    let s = gtk::glib::format_size(n).to_string();
    match crate::i18n::language() {
        "fr" => s.replace('.', ",").replace("bytes", "octets"),
        "nl" => s.replace('.', ","),
        "de" => s.replace('.', ",").replace("bytes", "Bytes"),
        _ => s,
    }
}

/// "12 Dec, 14:03" or "14:03" today.
pub fn when(unix: i64) -> String {
    let Ok(d) = gtk::glib::DateTime::from_unix_local(unix) else { return String::new() };
    let now = gtk::glib::DateTime::now_local().ok();
    let same_day = now.as_ref().is_some_and(|n| n.ymd() == d.ymd());
    crate::i18n::format_date(&d, if same_day { "%H:%M" } else { "%e %b, %H:%M" })
}



/// A settings group (SettingsKit.Group): mono upper-case label, the rows in a 28px card, a footer.
/// A long heading goes over two lines (GTK's own cuts it off with "…").
fn wrap_title(w: &gtk::Widget) {
    let mut c = w.first_child();
    while let Some(ch) = c {
        match ch.downcast_ref::<gtk::Label>() {
            Some(l) if l.has_css_class("heading") => {
                l.set_ellipsize(gtk::pango::EllipsizeMode::None);
                l.set_wrap(true);
                l.set_wrap_mode(gtk::pango::WrapMode::WordChar);
            }
            Some(_) => {}
            None => wrap_title(&ch),
        }
        c = ch.next_sibling();
    }
}

pub fn group(title: Option<&str>, footer: Option<&str>) -> adw::PreferencesGroup {
    let g = adw::PreferencesGroup::new();
    if let Some(t) = title {
        g.set_title(&glib_escape(&t.to_uppercase()));
        wrap_title(g.upcast_ref());
    }
    g.add_css_class("ctrl-group");
    if let Some(f) = footer {
        g.set_description(Some(&glib_escape(f)));
    }
    g
}

/// A switch row with its tile; ticks like the system switches.
pub fn switch_row(title: &str, subtitle: Option<&str>, icon: Option<&str>, active: bool, on: impl Fn(bool) + 'static) -> adw::SwitchRow {
    let r = adw::SwitchRow::builder().title(glib_escape(title)).active(active).build();
    if let Some(s) = subtitle {
        r.set_subtitle(&glib_escape(s));
    }
    if let Some(i) = icon {
        r.add_prefix(&tile(i));
    }
    r.connect_active_notify(move |r| {
        crate::app::haptic(if r.is_active() { crate::haptic::ON } else { crate::haptic::OFF });
        on(r.is_active());
    });
    r
}

/// A row that shows the current value; tapping it opens a list to pick another (GroupChoice).
pub fn choice_row(parent: &impl IsA<gtk::Widget>, title: &str, icon: Option<&str>, options: Vec<(String, String)>, selected: &str, on: impl Fn(&str) + 'static) -> adw::ActionRow {
    choice_row_asked(parent, title, icon, options, selected, |_, yes| yes(), on)
}

/// [choice_row] with a question first: `ask(value, yes)` calls `yes` when the value may be taken, else the
/// row stays as it is.
pub fn choice_row_asked(parent: &impl IsA<gtk::Widget>, title: &str, icon: Option<&str>, options: Vec<(String, String)>, selected: &str, ask: impl Fn(&str, Box<dyn Fn()>) + 'static, on: impl Fn(&str) + 'static) -> adw::ActionRow {
    let r = row(icon, title, None);
    let value = gtk::Label::builder().css_classes(["ctrl-meta"]).wrap(true).justify(gtk::Justification::Right).xalign(1.0).max_width_chars(14).build();
    let cur = options.iter().find(|o| o.0 == selected).map(|o| o.1.clone()).unwrap_or_default();
    // "15 min" stays on one line; only a long value may take two.
    let large = large_text();
    let shown = move |v: &str| if v.chars().count() <= 14 && !large { v.replace(' ', "\u{a0}") } else { v.to_string() };
    value.set_label(&shown(&cur));
    add_end(&r, &value);
    r.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    r.set_activatable(true);
    let (ask, on) = (std::rc::Rc::new(ask), std::rc::Rc::new(on));
    let parent = parent.clone().upcast::<gtk::Widget>();
    let title = title.to_string();
    let selected = std::rc::Rc::new(std::cell::RefCell::new(selected.to_string()));
    r.connect_activated(move |_| {
        let d = adw::AlertDialog::new(Some(&title), None);
        let lb = list();
        let mut group: Option<gtk::CheckButton> = None;
        for (k, label) in &options {
            let cb = gtk::CheckButton::builder().active(*k == *selected.borrow()).build();
            if let Some(g) = &group {
                cb.set_group(Some(g));
            } else {
                group = Some(cb.clone());
            }
            let row = adw::ActionRow::builder().title(glib_escape(label)).build();
            crate::ui::widgets::activates(&row, &cb);
            row.add_prefix(&cb);
            let (k, ask, on, value, label, d2, sel) = (k.clone(), ask.clone(), on.clone(), value.clone(), label.clone(), d.clone(), selected.clone());
            cb.connect_toggled(move |cb| {
                if cb.is_active() {
                    let (k2, on, value, label, sel) = (k.clone(), on.clone(), value.clone(), label.clone(), sel.clone());
                    let yes = move || {
                        value.set_label(&shown(&label));
                        sel.replace(k2.clone());
                        on(&k2);
                    };
                    ask(&k, Box::new(yes));
                    d2.close();
                }
            });
            lb.append(&row);
        }
        d.set_extra_child(Some(&lb));
        d.add_response("close", t("Close"));
        d.present(Some(&parent));
    });
    r
}

/// A row for a whole number: one that can't be is said below its title, and the last good one stays saved.
pub fn says_range(row: &adw::SpinRow) -> crate::ui::number::Field<adw::SpinRow> {
    let field = crate::ui::number::guard(row, 1);
    // (The row is no number field itself: it holds one.)
    if let Some(spin) = row.delegate().and_downcast::<gtk::SpinButton>() {
        crate::ui::passing::by(&spin);
    }
    // (GTK takes a typed number over only when the cursor leaves the field: closing the app before that lost it.)
    let take = {
        let (n, r) = (field.clone(), row.downgrade());
        move || {
            if let (Some(v), Some(r)) = (n.number(), r.upgrade())
                && r.value() != v
            {
                r.set_value(v);
            }
        }
    };
    let t = take.clone();
    row.connect_unmap(move |_| t());
    let typed = std::rc::Rc::new(std::cell::Cell::new(0u32));
    let (n, r, usual) = (field.clone(), row.downgrade(), row.subtitle().unwrap_or_default());
    field.on_change(move || {
        if let Some(r) = r.upgrade() {
            let a = r.adjustment();
            let range = crate::i18n::f("A number from {lowest} to {highest}", &[("lowest", &(a.lower() as i64)), ("highest", &(a.upper() as i64))]);
            r.set_subtitle(if n.number().is_some() { &usual } else { &range });
            // (Once typing has stopped: "500" isn't 5 first.)
            typed.set(typed.get().wrapping_add(1));
            let (now, typed, take) = (typed.get(), typed.clone(), take.clone());
            let (n, r) = (n.clone(), r.downgrade());
            gtk::glib::timeout_add_local_once(std::time::Duration::from_millis(700), move || {
                // (Written as the field writes it, else the text would change under the cursor: "05" waits until it leaves.)
                if typed.get() == now && n.number().is_some_and(|v| n.typed() == v.to_string()) && r.upgrade().is_some_and(|r| r.is_mapped()) {
                    take();
                }
            });
        }
    });
    field
}

pub fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = gtk::Label::builder().label(text).xalign(0.0).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).build();
    for c in classes {
        l.add_css_class(c);
    }
    l
}

pub fn vbox(spacing: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Vertical, spacing)
}

pub fn hbox(spacing: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Horizontal, spacing)
}

pub fn clear(b: &gtk::Box) {
    while let Some(c) = b.first_child() {
        b.remove(&c);
        crate::ui::release::removed(&c);
    }
}

pub fn icon(name: &str, size: i32, classes: &[&str]) -> gtk::Image {
    let i = gtk::Image::from_icon_name(name);
    i.set_pixel_size(size);
    for c in classes {
        i.add_css_class(c);
    }
    i
}

/// A full-width button with an icon and a label: [accent] for the main action, else outlined.
pub fn wide_button(icon_name: &str, text: &str, accent: bool, on: impl Fn() + 'static) -> gtk::Button {
    // A long name takes a second line.
    let content = gtk::Box::builder().spacing(8).halign(gtk::Align::Center).build();
    content.append(&gtk::Image::from_icon_name(icon_name));
    content.append(&gtk::Label::builder().label(text).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).natural_wrap_mode(gtk::NaturalWrapMode::None).justify(gtk::Justification::Center).build());
    let b = gtk::Button::builder().child(&content).css_classes([if accent { "accent-button" } else { "outline-button" }]).build();
    b.connect_clicked(move |_| on());
    b
}

/// A row that opens something.
pub fn nav_row(title: &str, subtitle: Option<&str>, icon_name: Option<&str>, on: impl Fn() + 'static) -> adw::ActionRow {
    let r = row(icon_name, title, subtitle);
    r.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    r.set_activatable(true);
    r.connect_activated(move |_| on());
    r
}

/// A row that does something when tapped.
pub fn action_row(title: &str, subtitle: Option<&str>, icon_name: Option<&str>, on: impl Fn() + 'static) -> adw::ActionRow {
    let r = row(icon_name, title, subtitle);
    r.set_activatable(true);
    r.connect_activated(move |_| on());
    r
}

/// One entry of a pop-up menu (CtrlDropdownMenuItem): icon, label, red when [danger].
pub struct MenuItem {
    pub icon: &'static str,
    pub label: String,
    pub danger: bool,
    pub on: Rc<dyn Fn()>,
}

pub fn item(icon: &'static str, label: &str, on: impl Fn() + 'static) -> MenuItem {
    MenuItem { icon, label: label.to_string(), danger: false, on: Rc::new(on) }
}

pub fn danger_item(icon: &'static str, label: &str, on: impl Fn() + 'static) -> MenuItem {
    MenuItem { icon, label: label.to_string(), danger: true, on: Rc::new(on) }
}

/// A pop-up menu under [anchor] with [items] (None draws a separator).
pub fn popup_menu(anchor: &impl IsA<gtk::Widget>, items: Vec<Option<MenuItem>>) {
    let pop = gtk::Popover::builder().has_arrow(false).css_classes(["ctrl-menu"]).build();
    let b = vbox(0);
    let mut labels = Vec::new();
    for it in items {
        let Some(it) = it else {
            b.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
            continue;
        };
        let row = hbox(14);
        row.append(&icon(it.icon, 18, &[]));
        let l = gtk::Label::builder().label(&it.label).xalign(0.0).hexpand(true).build();
        row.append(&l);
        labels.push(l);
        let btn = gtk::Button::builder().child(&row).css_classes(["flat", "menu-entry"]).build();
        if it.icon == "object-select-symbolic" {
            btn.update_state(&[gtk::accessible::State::Selected(Some(true))]); // (The tick is a picture: a screen reader hears it here.)
        }
        if it.danger {
            btn.add_css_class("danger");
        }
        let (p, on) = (pop.clone(), it.on.clone());
        btn.connect_clicked(move |_| {
            p.popdown();
            let on = on.clone();
            glib::idle_add_local_once(move || on());
        });
        b.append(&btn);
    }
    let sc = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).propagate_natural_height(true).max_content_height(520).child(&b).build();
    // Large text: a menu wider than the window gets the window's width and its longer lines wrap.
    let room = anchor.root().map(|r| r.width() - 28).unwrap_or(0);
    if room > 0 && b.measure(gtk::Orientation::Horizontal, -1).1 > room {
        labels.iter().for_each(|l| l.set_wrap(true));
        b.set_width_request(room);
    }
    pop.set_child(Some(&sc));
    pop.set_parent(anchor);
    pop.connect_closed(|p| {
        let p = p.clone();
        glib::idle_add_local_once(move || p.unparent());
    });
    pop.popup();
}

/// A password entry with a show/hide button.
pub fn password_entry(placeholder: &str) -> gtk::PasswordEntry {
    let e = gtk::PasswordEntry::builder().show_peek_icon(true).placeholder_text(placeholder).activates_default(true).build();
    crate::ui::hint::fits(&e);
    e.update_property(&[gtk::accessible::Property::Label(placeholder)]);
    e
}

/// A labelled field (CtrlTextField): a caption above, an optional hint below.
pub fn field(caption: &str, entry: &impl IsA<gtk::Widget>, hint: Option<&str>) -> gtk::Box {
    let b = vbox(4);
    // The caption is the field's name for a screen reader too.
    entry.upcast_ref::<gtk::Widget>().update_property(&[gtk::accessible::Property::Label(caption)]);
    b.append(&label(caption, &["field-caption"]));
    b.append(entry);
    if let Some(h) = hint {
        b.append(&label(h, &["field-note"]));
    }
    b
}

/// The top bar of a sheet: a long title goes over two lines (GTK's own cuts it off with "…").
fn sheet_bar(title: &str) -> adw::HeaderBar {
    let l = gtk::Label::builder().label(title).justify(gtk::Justification::Center).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).natural_wrap_mode(gtk::NaturalWrapMode::None).lines(2).ellipsize(gtk::pango::EllipsizeMode::End).css_classes(["heading"]).build();
    adw::HeaderBar::builder().title_widget(&super::title_slot::Slot::around(&l)).build()
}

/// How wide a sheet asks to be: 520, or the window where that's narrower. (Its height is measured at this width: at 520
/// on a phone the text took fewer lines than on the page, and the last line stood on the edge of the screen.)
fn sheet_width(parent: &impl IsA<gtk::Widget>) -> i32 {
    match parent.as_ref().root().map_or(0, |r| r.width()) {
        w if w > 0 => w.min(520),
        _ => 520,
    }
}

/// A bottom sheet (adw::Dialog) with a header bar and [child].
pub fn sheet(parent: &impl IsA<gtk::Widget>, title: &str, child: &impl IsA<gtk::Widget>) -> adw::Dialog {
    let d = adw::Dialog::builder().content_width(sheet_width(parent)).title(title).build();
    let tv = adw::ToolbarView::new();
    tv.add_top_bar(&sheet_bar(title));
    let sc = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).propagate_natural_height(true).min_content_height(160).max_content_height(640).child(child).build();
    tv.set_content(Some(&sc));
    d.set_child(Some(&tv));
    crate::ui::says::says(&d);
    d.present(Some(parent));
    d
}

/// An empty state: a big icon in a tile, a title and a line of text.
pub fn message_view(icon_name: &str, title: &str, body: Option<&str>) -> gtk::Box {
    let b = vbox(10);
    b.set_valign(gtk::Align::Center);
    b.set_halign(gtk::Align::Center);
    b.set_margin_top(48);
    b.set_margin_bottom(48);
    let i = icon(icon_name, 30, &["ctrl-tile-big"]);
    i.set_halign(gtk::Align::Center);
    i.set_size_request(64, 64);
    b.append(&i);
    let tl = gtk::Label::builder().label(title).justify(gtk::Justification::Center).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).css_classes(["title-3"]).build();
    b.append(&tl);
    if let Some(body) = body {
        b.append(&gtk::Label::builder().label(body).justify(gtk::Justification::Center).wrap(true).max_width_chars(36).css_classes(["dim-label"]).build());
    }
    b
}

/// A dialog asking for one line of text.
pub fn ask_text(parent: &impl IsA<gtk::Widget>, title: &str, body: Option<&str>, initial: &str, confirm_label: &str, on: impl Fn(String) + 'static) {
    let d = adw::AlertDialog::new(Some(title), body);
    let entry = gtk::Entry::builder().text(initial).activates_default(true).build();
    d.set_extra_child(Some(&entry));
    d.add_responses(&[("cancel", t("Cancel")), ("ok", confirm_label)]);
    d.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    d.set_default_response(Some("ok"));
    d.set_close_response("cancel");
    let e2 = entry.clone();
    d.connect_response(None, move |_, r| {
        if r == "ok" && !e2.text().trim().is_empty() {
            on(e2.text().trim().to_string());
        }
    });
    d.present(Some(parent));
    glib::idle_add_local_once(move || {
        entry.grab_focus();
    });
}


/// Opens a link in the browser.
pub fn open_uri(parent: &impl IsA<gtk::Widget>, uri: &str) {
    let win = parent.as_ref().root().and_downcast::<gtk::Window>();
    crate::ui::lock::expect_return();
    gtk::UriLauncher::new(uri).launch(win.as_ref(), gtk::gio::Cancellable::NONE, |_| {});
}

/// A short date ("14 Dec 2026") from a server date.
pub fn date(iso: &str) -> String {
    let Some(secs) = vaultcore::bw::api::parse_iso(iso) else { return String::new() };
    gtk::glib::DateTime::from_unix_local(secs).ok().map(|d| crate::i18n::format_date(&d, "%e %b %Y, %H:%M")).map(|s| s.trim().to_string()).unwrap_or_default()
}

/// Makes `row` toggle `w` when tapped, like AdwActionRow's activatable-widget, without the handler
/// ids libadwaita keeps on `w` (they'd be gone once a closed screen is released: GLib criticals).
pub fn activates(row: &adw::ActionRow, w: &impl IsA<gtk::Widget>) {
    row.set_activatable(true);
    let w = w.downgrade();
    row.connect_activated(move |_| {
        if let Some(w) = w.upgrade() {
            w.activate();
        }
    });
}

/// A text view without a scroller of its own only knows its own lines: while you type past the edge, its page stays where it
/// is and you no longer see what you write. So after each change you make, the page follows the line with the cursor, if that
/// is out of sight or under the floating tab bar.
pub fn follows_cursor(view: &gtk::TextView) {
    use gtk::prelude::*;
    let (view, asked) = (view.downgrade(), std::rc::Rc::new(std::cell::Cell::new(false)));
    let Some(buffer) = view.upgrade().map(|v| v.buffer()) else { return };
    // (Typing, Enter, deleting and pasting; not a text the app puts in.)
    buffer.connect_end_user_action(move |_| {
        let Some(v) = view.upgrade().filter(|v| v.has_focus() && !asked.replace(true)) else { return };
        // The text, and with it the page, gets its new height in the frames after this.
        let (asked, height, frames) = (asked.clone(), std::cell::Cell::new(-1.0), std::cell::Cell::new(0));
        v.add_tick_callback(move |v, _| {
            frames.set(frames.get() + 1);
            let page = v.ancestor(gtk::ScrolledWindow::static_type()).and_downcast::<gtk::ScrolledWindow>();
            let upper = page.as_ref().map_or(0.0, |p| p.vadjustment().upper());
            if frames.get() < 3 || (height.replace(upper) != upper && frames.get() < 12) {
                return gtk::glib::ControlFlow::Continue;
            }
            asked.set(false);
            if let Some(page) = page {
                line_in_sight(v, &page);
            }
            gtk::glib::ControlFlow::Break
        });
    });
}

fn line_in_sight(v: &gtk::TextView, page: &gtk::ScrolledWindow) {
    use gtk::prelude::*;
    let line = v.cursor_locations(None).0;
    let (x, y) = v.buffer_to_window_coords(gtk::TextWindowType::Widget, line.x(), line.y());
    let at = |w: &gtk::Widget, x: i32, y: i32| v.compute_point(w, &gtk::graphene::Point::new(x as f32, y as f32));
    let Some(top) = at(page.upcast_ref(), x, y).map(|p| f64::from(p.y())) else { return };
    let (a, bottom) = (page.vadjustment(), top + f64::from(line.height()));
    let room = a.page_size();
    // The tab bar lies over the middle of the end of the page.
    let covered = || {
        let root = v.root()?.upcast::<gtk::Widget>();
        let p = at(&root, v.width() / 2, y + line.height() / 2)?;
        let on = root.pick(f64::from(p.x()), f64::from(p.y()), gtk::PickFlags::INSENSITIVE)?;
        Some(on != *v.upcast_ref::<gtk::Widget>() && !on.is_ancestor(v) && !v.is_ancestor(&on))
    };
    let by = if top < 0.0 {
        top - 8.0
    } else if bottom > room {
        bottom + 8.0 - room
    } else if top > room / 2.0 && covered().unwrap_or(false) {
        (bottom + 96.0 - room).clamp(0.0, top)
    } else {
        return;
    };
    a.set_value(a.value() + by);
}

// SPDX-License-Identifier: GPL-3.0-only
//! Copying secrets: marked as secret for clipboard managers (x-kde-passwordManagerHint, which KDE's
//! and several other clipboard histories skip), cleared again after the time set in Settings if
//! the clipboard still holds what VaultCtrl put there, and VaultCtrl stays alive until then so the
//! copied text stays pasteable even when its window was closed (Wayland clipboards live in the app
//! that copied).

use std::cell::RefCell;

use gtk::prelude::*;
use gtk::{gdk, gio, glib};


thread_local! {
    static OURS: RefCell<Option<gdk::ContentProvider>> = const { RefCell::new(None) };
    static TIMER: RefCell<Option<glib::SourceId>> = const { RefCell::new(None) };
    static HOLD: RefCell<Option<gio::ApplicationHoldGuard>> = const { RefCell::new(None) };
}

fn clipboard() -> Option<gdk::Clipboard> {
    gdk::Display::default().map(|d| d.clipboard())
}

/// Copies `text`; `secret` ones get the password-manager hint and are cleared later. Toasts `what`.
pub fn copy(text: &str, secret: bool, what: &str) {
    let Some(cb) = clipboard() else { return };
    let plain = gdk::ContentProvider::for_value(&text.to_value());
    let provider = if secret {
        let hint = gdk::ContentProvider::for_bytes("x-kde-passwordManagerHint", &glib::Bytes::from_static(b"secret"));
        gdk::ContentProvider::new_union(&[plain, hint])
    } else {
        plain
    };
    if cb.set_content(Some(&provider)).is_err() {
        cb.set_text(text);
    }
    crate::app::haptic(crate::haptic::TOUCH);
    let clear_after = crate::data::prefs::load().clipboard_clear;
    TIMER.with(|t| {
        if let Some(id) = t.borrow_mut().take() {
            id.remove();
        }
    });
    if secret {
        OURS.with(|o| o.replace(Some(provider)));
        // Keep the app (and so the clipboard) alive while it matters.
        let hold_secs = if clear_after > 0 { clear_after } else { 120 };
        if let Some(app) = crate::app::get() {
            HOLD.with(|h| h.replace(Some(app.hold())));
        }
        let id = glib::timeout_add_seconds_local_once(hold_secs, move || {
            TIMER.with(|t| t.borrow_mut().take());
            if clear_after > 0 {
                clear_if_ours();
            }
            HOLD.with(|h| h.borrow_mut().take());
        });
        TIMER.with(|t| t.replace(Some(id)));
    }
    if !what.is_empty() {
        crate::ui::window::toast(what);
    }
}

/// Clears the clipboard if it still holds the secret VaultCtrl copied.
pub fn clear_if_ours() {
    let Some(cb) = clipboard() else { return };
    let ours = OURS.with(|o| o.borrow_mut().take());
    if let (Some(ours), Some(cur)) = (ours, cb.content()) {
        if cb.is_local() && cur == ours {
            cb.set_text("");
            let _ = cb.set_content(None::<&gdk::ContentProvider>);
        }
    }
}

/// When the vault locks, a copied secret goes too.
pub fn on_lock() {
    clear_if_ours();
}

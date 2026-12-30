// SPDX-License-Identifier: GPL-3.0-only
//! Logging in (the Bitwarden apps' login flow): the server (bitwarden.com, bitwarden.eu or a
//! self-hosted Bitwarden or Vaultwarden), e-mail and master password; then, if the account asks,
//! two-step login (authenticator app, e-mail code, YubiKey OTP, Duo in the browser) or Bitwarden's
//! new-device code. A personal API key works too, for when Bitwarden's cloud wants a captcha.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use gtk::glib;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::data::{prefs, store};
use crate::i18n::{f, t};
use crate::rt;
use crate::ui::widgets::*;
use crate::ui::window::Window;
use vaultcore::bw::api::{Login, LoginOk, field_str};
use vaultcore::bw::session::{Pending, Session};

thread_local! {
    /// Waiting for Duo's answer from the browser: (code, state).
    static DUO: RefCell<Option<Box<dyn Fn(String, String)>>> = const { RefCell::new(None) };
}

/// bitwarden://duo-callback?code=…&state=… (from the web vault's Duo connector, client "desktop").
pub fn duo_callback(uri: &str) {
    let Ok(u) = url::Url::parse(uri) else { return };
    if u.scheme() != "bitwarden" {
        return;
    }
    let get = |k: &str| u.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.to_string()).unwrap_or_default();
    let (code, state) = (get("code"), get("state"));
    if code.is_empty() {
        return;
    }
    DUO.with(|d| {
        if let Some(f) = d.borrow().as_ref() {
            f(code, state);
        }
    });
}

fn device_id() -> String {
    // One identifier per installation, kept with the settings (Bitwarden's appId).
    let p = prefs::dir().join("device-id");
    if let Ok(s) = std::fs::read_to_string(&p) {
        if uuid::Uuid::parse_str(s.trim()).is_ok() {
            return s.trim().to_string();
        }
    }
    let id = uuid::Uuid::new_v4().to_string();
    store::write_private(&p, id.as_bytes());
    id
}

fn region_name(r: &str) -> &'static str {
    match r {
        "eu" => "bitwarden.eu",
        "self" => t("Self-hosted"),
        _ => "bitwarden.com",
    }
}

/// Logged in: keep the account, open the vault and sync.
fn finish(w: &Window, p: &Pending, ok: LoginOk) -> Result<(), String> {
    crate::data::guard::ask_again();
    let s = Session::from_login(p, ok, Arc::new(store::Sealed::new())).map_err(|e| crate::i18n::err(&e))?;
    prefs::update(|x| {
        x.last_email = p.email.clone();
        x.last_region = p.region.clone();
        x.last_server = p.base.clone();
    });
    w.set_session(Some(Arc::new(s)));
    crate::ui::lock::logged_in(w);
    Ok(())
}

/// What a login answer leads to: the vault, two-step login, the new-device code, or an error.
fn handle(w: &Window, p: Arc<Pending>, r: anyhow::Result<Login>, err: &dyn Fn(String)) {
    match r {
        Ok(Login::Ok(ok)) => {
            if let Err(e) = finish(w, &p, ok) {
                err(e);
            }
        }
        Ok(Login::TwoFactor { providers, details }) => w.push(&two_factor_page(w, p, providers, details)),
        Ok(Login::NewDevice) => w.push(&new_device_page(w, p)),
        Err(e) => err(crate::i18n::err(&e)),
    }
}

fn form_page(title: &str, tag: &str, content: &gtk::Box, back: bool) -> adw::NavigationPage {
    let clamp = adw::Clamp::builder().maximum_size(460).child(content).build();
    let sw = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).vexpand(true).child(&clamp).build();
    if back {
        return sub_page(title, tag, &sw, &[]);
    }
    let tv = adw::ToolbarView::new();
    let hb = adw::HeaderBar::builder().show_title(false).css_classes(["home-top"]).build();
    hb.pack_start(&gtk::Label::builder().label("VaultCtrl").css_classes(["wordmark"]).build());
    tv.add_top_bar(&hb);
    tv.set_content(Some(&sw));
    adw::NavigationPage::builder().title(title).can_pop(back).child(&tv).build()
}

fn column() -> gtk::Box {
    let col = vbox(14);
    col.set_margin_start(20);
    col.set_margin_end(20);
    col.set_margin_top(8);
    col.set_margin_bottom(32);
    col
}

fn error_label() -> (gtk::Label, Rc<dyn Fn(&str)>) {
    let l = label("", &["error-text"]);
    l.set_visible(false);
    let l2 = l.clone();
    (l, Rc::new(move |s: &str| {
        l2.set_label(s);
        l2.set_visible(!s.is_empty());
    }))
}

pub fn page(w: &Window) -> adw::NavigationPage {
    let p = prefs::load();
    let col = column();
    let hero = vbox(8);
    hero.set_margin_top(12);
    let tile = icon("dialog-password-symbolic", 30, &["ctrl-tile-big", "ctrl-tile-accent"]);
    tile.set_halign(gtk::Align::Start);
    tile.set_size_request(64, 64);
    hero.append(&tile);
    hero.append(&crate::ui::widgets::page_title(t("Log in"), None));
    hero.append(&label(t("Your Bitwarden or Vaultwarden account. Everything is encrypted and decrypted on this phone; your master password never leaves it."), &["dim-label"]));
    col.append(&hero);

    let region = Rc::new(RefCell::new(if p.last_region.is_empty() { "us".to_string() } else { p.last_region.clone() }));
    let server = gtk::Entry::builder().placeholder_text("https://vault.example.org").text(&p.last_server).input_purpose(gtk::InputPurpose::Url).build();
    crate::ui::hint::fits(&server);
    server.add_css_class("card");
    let server_field = field(t("Server address"), &server, Some(t("Your Vaultwarden or self-hosted Bitwarden, as in the web vault's address.")));
    server_field.set_visible(region.borrow().as_str() == "self");
    col.append(&section(t("Server"), &[]));
    let host = gtk::Label::builder().xalign(0.0).css_classes(["ctrl-meta"]).margin_start(4).build();
    let host_for = |k: &str| match k {
        "us" => "bitwarden.com (US)",
        "eu" => "bitwarden.eu (EU)",
        _ => "",
    };
    host.set_label(host_for(&region.borrow()));
    host.set_visible(region.borrow().as_str() != "self");
    let seg = {
        let cur = region.borrow().clone();
        let (region, sf, host) = (region.clone(), server_field.clone(), host.clone());
        segment(&[("us", "US".into()), ("eu", "EU".into()), ("self", t("Self-hosted").into())], &cur, move |k| {
            region.replace(k.to_string());
            sf.set_visible(k == "self");
            host.set_label(host_for(k));
            host.set_visible(k != "self");
        })
    };
    col.append(&seg);
    col.append(&host);
    col.append(&server_field);
    let email = gtk::Entry::builder().placeholder_text("alex@example.org").text(&p.last_email).input_purpose(gtk::InputPurpose::Email).build();
    crate::ui::hint::fits(&email);
    email.add_css_class("card");
    col.append(&field(t("E-mail address"), &email, None));
    let pw = password_entry(t("Master password"));
    pw.add_css_class("card");
    col.append(&field(t("Master password"), &pw, None));
    let (err, set_err) = error_label();
    col.append(&err);
    let go = primary(t("Log in"));
    col.append(&go);
    let spinner = adw::Spinner::builder().width_request(28).height_request(28).halign(gtk::Align::Center).visible(false).build();
    col.append(&spinner);
    let api_key = gtk::Button::builder().label(t("Log in with an API key")).css_classes(["flat"]).halign(gtk::Align::Center).build();
    crate::ui::widgets::two_lines(&api_key);
    col.append(&api_key);
    col.append(&label(t("Passkey, SSO and \"log in with device\" logins aren't available in VaultCtrl: use your master password."), &["caption", "dim-label"]));

    let busy = Rc::new(Cell::new(false));
    let submit: Rc<dyn Fn()> = {
        let (w, region, server, email, pw, go, spinner, busy, set_err) = (w.clone(), region.clone(), server.clone(), email.clone(), pw.clone(), go.clone(), spinner.clone(), busy.clone(), set_err.clone());
        Rc::new(move || {
            let (r, base, mail) = (region.borrow().clone(), server.text().trim().to_string(), email.text().trim().to_string());
            let password = Zeroizing::new(pw.text().to_string());
            if mail.is_empty() || !mail.contains('@') {
                set_err(t("Enter your e-mail address"));
                return;
            }
            if password.is_empty() {
                set_err(t("Enter your master password"));
                return;
            }
            if r == "self" && base.is_empty() {
                set_err(t("Enter your server's address"));
                return;
            }
            if busy.replace(true) {
                return;
            }
            set_err("");
            go.set_sensitive(false);
            spinner.set_visible(true);
            let (w, go, spinner, busy, set_err, pw) = (w.clone(), go.clone(), spinner.clone(), busy.clone(), set_err.clone(), pw.clone());
            rt::spawn_local(async move {
                let id = device_id();
                let name = crate::ui::window::device_name();
                let r = rt::run(async move {
                    let p = Arc::new(Pending::start(&r, &base, &id, &name, &mail, password).await?);
                    // Weaker than this account had before on this phone: nothing is sent.
                    let server = if r == "self" { base.clone() } else { r.clone() };
                    if crate::data::prefs::kdf_floor(&server, &mail).is_some_and(|floor| p.kdf.strength() < floor) {
                        anyhow::bail!("{}", t("The server asks for weaker protection of your master password than this account had before, so VaultCtrl didn't send it. If you lowered the KDF settings yourself, raise them again in the web vault (Settings › Security › Keys); otherwise your server may have been tampered with."));
                    }
                    let res = p.login(None, None).await;
                    if res.is_ok() {
                        crate::data::prefs::kdf_remember(&server, &mail, p.kdf.strength());
                    }
                    Ok::<_, anyhow::Error>((p, res))
                })
                .await;
                busy.set(false);
                go.set_sensitive(true);
                spinner.set_visible(false);
                match r {
                    Ok((p, res)) => {
                        pw.set_text("");
                        let se = set_err.clone();
                        let weak = res.is_ok() && p.kdf.is_weak();
                        handle(&w, p, res, &move |e| se(&e));
                        if weak {
                            let d = adw::AlertDialog::new(Some(t("Weak password protection")), Some(t("This account stretches your master password with fewer than 600,000 PBKDF2 rounds, Bitwarden's current minimum. Someone who gets hold of the server's data could guess the password faster. Raise it in the web vault: Settings › Security › Keys.")));
                            d.add_response("ok", t("OK"));
                            d.present(Some(w.widget()));
                        }
                    }
                    Err(e) => set_err(&crate::i18n::err(&e)),
                }
            });
        })
    };
    {
        let s = submit.clone();
        go.connect_clicked(move |_| s());
        let s = submit.clone();
        pw.connect_activate(move |_| s());
    }
    {
        let (w, region, server) = (w.clone(), region.clone(), server.clone());
        api_key.connect_clicked(move |_| api_key_sheet(&w, &region.borrow(), server.text().trim()));
    }
    form_page(t("Log in"), "login", &col, false)
}

fn api_key_sheet(w: &Window, region: &str, base: &str) {
    let col = column();
    col.append(&label(&f("Your personal API key from the web vault (Settings › Security › Keys) for {server}. The master password still decrypts your vault.", &[("server", &if region == "self" { base.to_string() } else { region_name(region).to_string() })]), &["dim-label"]));
    let id = gtk::Entry::builder().placeholder_text("user.…").build();
    crate::ui::hint::fits(&id);
    id.add_css_class("card");
    col.append(&field("client_id", &id, None));
    let secret = password_entry("client_secret");
    secret.add_css_class("card");
    col.append(&field("client_secret", &secret, None));
    let pw = password_entry(t("Master password"));
    pw.add_css_class("card");
    col.append(&field(t("Master password"), &pw, None));
    let (err, set_err) = error_label();
    col.append(&err);
    let go = primary(t("Log in"));
    col.append(&go);
    let d = sheet(w.widget(), t("Log in with an API key"), &col);
    let (w, region, base) = (w.clone(), region.to_string(), base.to_string());
    go.connect_clicked(move |b| {
        let (cid, sec, password) = (id.text().trim().to_string(), Zeroizing::new(secret.text().trim().to_string()), Zeroizing::new(pw.text().to_string()));
        if cid.is_empty() || sec.is_empty() || password.is_empty() {
            set_err(t("Fill in all three"));
            return;
        }
        b.set_sensitive(false);
        set_err("");
        let (w, d, b, set_err, region, base) = (w.clone(), d.clone(), b.clone(), set_err.clone(), region.clone(), base.clone());
        rt::spawn_local(async move {
            let devid = device_id();
            let name = crate::ui::window::device_name();
            let (r2, b2) = (region.clone(), base.clone());
            let r = rt::run(async move { Session::from_api_key(&r2, &b2, &devid, &name, &cid, &sec, password, Arc::new(store::Sealed::new())).await }).await;
            b.set_sensitive(true);
            match r {
                Ok(s) => {
                    let email = s.account().email;
                    prefs::update(|x| {
                        x.last_email = email;
                        x.last_region = region;
                        x.last_server = base;
                    });
                    w.set_session(Some(Arc::new(s)));
                    d.close();
                    crate::ui::lock::logged_in(&w);
                }
                Err(e) => set_err(&crate::i18n::err(&e)),
            }
        });
    });
}

fn provider_name(p: i32) -> &'static str {
    match p {
        0 => t("Authenticator app"),
        1 => t("E-mail"),
        2 | 6 => "Duo",
        3 => "YubiKey OTP",
        7 => t("Passkey or security key (FIDO2)"),
        8 => t("Recovery code"),
        _ => t("Other method"),
    }
}

fn supported(p: i32) -> bool {
    matches!(p, 0 | 1 | 2 | 3 | 6)
}

fn two_factor_page(w: &Window, p: Arc<Pending>, providers: Vec<i32>, details: Value) -> adw::NavigationPage {
    let col = column();
    col.append(&crate::ui::widgets::page_title(t("Two-step login"), None));
    let usable: Vec<i32> = providers.iter().copied().filter(|x| supported(*x)).collect();
    // The order the Bitwarden apps prefer: Duo, YubiKey, authenticator, e-mail.
    let rank = |x: i32| match x {
        6 => 0,
        2 => 1,
        3 => 2,
        0 => 3,
        1 => 4,
        _ => 9,
    };
    let mut usable_sorted = usable.clone();
    usable_sorted.sort_by_key(|x| rank(*x));
    let current = Rc::new(Cell::new(usable_sorted.first().copied().unwrap_or(-1)));
    let body = vbox(14);
    col.append(&body);
    if usable.is_empty() {
        body.append(&label(&f("This account only offers {methods}, which VaultCtrl can't use (there is no way for a native app to use passkeys or FIDO2 keys for a Bitwarden server on Phosh). Add an authenticator app or e-mail as a second method in the web vault.", &[("methods", &providers.iter().map(|x| provider_name(*x)).collect::<Vec<_>>().join(", "))]), &["dim-label"]));
        return form_page(t("Two-step login"), "twofactor", &col, true);
    }
    let remember = gtk::Switch::builder().valign(gtk::Align::Center).build();
    let rem_row = hbox(12);
    rem_row.append(&gtk::Label::builder().label(t("Remember me on this phone")).hexpand(true).xalign(0.0).wrap(true).wrap_mode(gtk::pango::WrapMode::WordChar).build());
    rem_row.append(&remember);
    let code = gtk::Entry::builder().input_purpose(gtk::InputPurpose::Digits).activates_default(true).build();
    crate::ui::hint::fits(&code);
    code.add_css_class("card");
    let (err, set_err) = error_label();
    let go = primary(t("Continue"));
    let render: Rc<RefCell<Option<Rc<dyn Fn()>>>> = Rc::new(RefCell::new(None));
    let submit: Rc<dyn Fn(String)> = {
        let (w, p, current, remember, go, set_err) = (w.clone(), p.clone(), current.clone(), remember.clone(), go.clone(), set_err.clone());
        Rc::new(move |token: String| {
            if token.trim().is_empty() {
                return;
            }
            go.set_sensitive(false);
            set_err("");
            let (w, p, go, set_err) = (w.clone(), p.clone(), go.clone(), set_err.clone());
            let tf = (current.get(), token.trim().replace(' ', ""), remember.is_active());
            rt::spawn_local(async move {
                let p2 = p.clone();
                let r = rt::run(async move { p2.login(Some(tf), None).await }).await;
                go.set_sensitive(true);
                match r {
                    Ok(Login::TwoFactor { .. }) => set_err(t("That code didn't work. Try again.")),
                    other => {
                        let se = set_err.clone();
                        handle(&w, p, other, &move |e| se(&e));
                    }
                }
            });
        })
    };
    let draw: Rc<dyn Fn()> = {
        let (body, w, p, current, details, code, rem_row, err, go, set_err, submit, usable_sorted) = (body.clone(), w.clone(), p.clone(), current.clone(), details.clone(), code.clone(), rem_row.clone(), err.clone(), go.clone(), set_err.clone(), submit.clone(), usable_sorted.clone());
        let render2 = render.clone();
        Rc::new(move || {
            // (Not `clear`: the field, the switch and the button below are put back.)
            while let Some(c) = body.first_child() {
                body.remove(&c);
            }
            set_err("");
            let prov = current.get();
            body.append(&label(provider_name(prov), &["title-3"]));
            let d = details.get(prov.to_string()).cloned().unwrap_or(Value::Null);
            match prov {
                0 => body.append(&label(t("Enter the 6-digit code from your authenticator app."), &["dim-label"])),
                1 => {
                    let to = field_str(&d, "Email").unwrap_or_default();
                    body.append(&label(&f("Enter the code sent to {email}.", &[("email", &to)]), &["dim-label"]));
                    let again = gtk::Button::builder().label(t("Send the code again")).css_classes(["flat"]).halign(gtk::Align::Start).build();
                    crate::ui::widgets::two_lines(&again);
                    let send: Rc<dyn Fn(bool)> = {
                        let (p, set_err) = (p.clone(), set_err.clone());
                        Rc::new(move |loud: bool| {
                            let (p, set_err) = (p.clone(), set_err.clone());
                            rt::spawn_local(async move {
                                match rt::run(async move { p.send_email_code().await }).await {
                                    Ok(()) if loud => crate::ui::window::toast(t("Code sent")),
                                    Ok(()) => {}
                                    Err(e) => set_err(&crate::i18n::err(&e)),
                                }
                            });
                        })
                    };
                    let s2 = send.clone();
                    again.connect_clicked(move |_| s2(true));
                    body.append(&again);
                    // Bitwarden sends it as soon as e-mail is chosen, unless it's the only method (the server did).
                    if usable_sorted.len() > 1 {
                        send(false);
                    }
                }
                2 | 6 => {
                    body.append(&label(t("Duo opens in your browser. After you approve, the browser hands the answer back to VaultCtrl. If it doesn't, paste the address the browser ended on (bitwarden://duo-callback?…) below."), &["dim-label"]));
                    // Duo's page comes from the server: only an https:// address is opened, never
                    // another scheme (a local file or another app's link handler).
                    let url = field_str(&d, "AuthUrl").filter(|u| url::Url::parse(u).is_ok_and(|p| p.scheme() == "https")).unwrap_or_default();
                    let open = wide_button("web-browser-symbolic", t("Open Duo"), false, {
                        let w = w.clone();
                        move || open_uri(w.widget(), &url)
                    });
                    body.append(&open);
                    let s = submit.clone();
                    DUO.with(|x| x.replace(Some(Box::new(move |c, st| s(format!("{c}|{st}"))))));
                }
                3 => body.append(&label(t("Insert your YubiKey and touch it: it types the code into the field."), &["dim-label"])),
                _ => {}
            }
            code.set_text("");
            code.set_placeholder_text(Some(if prov == 2 || prov == 6 { "bitwarden://duo-callback?…" } else { t("Code") }));
            code.set_input_purpose(if prov == 0 || prov == 1 { gtk::InputPurpose::Digits } else { gtk::InputPurpose::FreeForm });
            body.append(&code);
            body.append(&rem_row);
            body.append(&err);
            body.append(&go);
            if usable_sorted.len() > 1 {
                let other = gtk::Button::builder().label(t("Use another method")).css_classes(["flat"]).halign(gtk::Align::Center).build();
                crate::ui::widgets::two_lines(&other);
                let (current, list, r3) = (current.clone(), usable_sorted.clone(), render2.clone());
                let w2 = w.clone();
                other.connect_clicked(move |b| {
                    let items: Vec<Option<MenuItem>> = list
                        .iter()
                        .map(|x| {
                            let (c, r4, x) = (current.clone(), r3.clone(), *x);
                            Some(item("dialog-password-symbolic", provider_name(x), move || {
                                c.set(x);
                                if let Some(f) = r4.borrow().as_ref() {
                                    f();
                                }
                            }))
                        })
                        .collect();
                    let _ = &w2;
                    popup_menu(b, items);
                });
                body.append(&other);
            }
            let unsupported: Vec<&str> = providers_unsupported(&details);
            if !unsupported.is_empty() {
                body.append(&label(&f("Not available here: {methods}.", &[("methods", &unsupported.join(", "))]), &["caption", "dim-label"]));
            }
            let c = code.clone();
            glib::idle_add_local_once(move || {
                c.grab_focus();
            });
        })
    };
    render.replace(Some(draw.clone()));
    // `draw` reaches itself through `render`: let go of it when the screen closes.
    {
        let render = render.clone();
        crate::ui::release::on_close(&code, move || {
            render.take();
        });
    }
    {
        let (s, c) = (submit.clone(), code.clone());
        go.connect_clicked(move |_| {
            let text = c.text().to_string();
            // A pasted Duo callback address.
            if text.starts_with("bitwarden://") {
                duo_callback(&text);
            } else {
                s(text);
            }
        });
        let g = go.clone();
        code.connect_activate(move |_| g.emit_clicked());
    }
    draw();
    let page = form_page(t("Two-step login"), "twofactor", &col, true);
    page.connect_hidden(|_| DUO.with(|d| d.replace(None)).map(|_| ()).unwrap_or(()));
    page
}

fn providers_unsupported(details: &Value) -> Vec<&'static str> {
    details.as_object().map(|o| o.keys().filter_map(|k| k.parse::<i32>().ok()).filter(|x| !supported(*x)).map(provider_name).collect()).unwrap_or_default()
}

fn new_device_page(w: &Window, p: Arc<Pending>) -> adw::NavigationPage {
    let col = column();
    col.append(&crate::ui::widgets::page_title(t("Verify it's you"), None));
    col.append(&label(&f("Bitwarden doesn't know this phone yet and e-mailed a code to {email}. Enter it to continue.", &[("email", &p.email)]), &["dim-label"]));
    let code = gtk::Entry::builder().input_purpose(gtk::InputPurpose::Digits).placeholder_text(t("Code")).build();
    crate::ui::hint::fits(&code);
    code.add_css_class("card");
    col.append(&code);
    let (err, set_err) = error_label();
    col.append(&err);
    let go = primary(t("Continue"));
    col.append(&go);
    let again = gtk::Button::builder().label(t("Send the code again")).css_classes(["flat"]).halign(gtk::Align::Center).build();
    crate::ui::widgets::two_lines(&again);
    col.append(&again);
    {
        let (p, set_err) = (p.clone(), set_err.clone());
        again.connect_clicked(move |_| {
            let (p, set_err) = (p.clone(), set_err.clone());
            rt::spawn_local(async move {
                match rt::run(async move { p.resend_new_device_code().await }).await {
                    Ok(()) => crate::ui::window::toast(t("Code sent")),
                    Err(e) => set_err(&crate::i18n::err(&e)),
                }
            });
        });
    }
    {
        let (w, p, c) = (w.clone(), p.clone(), code.clone());
        go.connect_clicked(move |b| {
            let otp = c.text().trim().to_string();
            if otp.is_empty() {
                return;
            }
            b.set_sensitive(false);
            let (w, p, b, set_err) = (w.clone(), p.clone(), b.clone(), set_err.clone());
            rt::spawn_local(async move {
                let p2 = p.clone();
                let r = rt::run(async move { p2.login(None, Some(otp)).await }).await;
                b.set_sensitive(true);
                match r {
                    Ok(Login::NewDevice) => set_err(t("That code didn't work. Try again.")),
                    other => {
                        let se = set_err.clone();
                        handle(&w, p, other, &move |e| se(&e));
                    }
                }
            });
        });
        let g = go.clone();
        code.connect_activate(move |_| g.emit_clicked());
    }
    form_page(t("Verify it's you"), "newdevice", &col, true)
}

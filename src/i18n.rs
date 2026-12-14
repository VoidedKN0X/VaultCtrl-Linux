// SPDX-License-Identifier: GPL-3.0-only
//! Translations: English, Dutch, French and German, following the phone's language. The tables are
//! compiled in (data/i18n/*.json, built by scripts/i18n.py from data/i18n/manual-*.json).

use std::collections::HashMap;
use std::sync::OnceLock;

static TABLE: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();

pub fn language() -> &'static str {
    for name in gtk::glib::language_names() {
        let n = name.as_str();
        for l in ["nl", "fr", "de"] {
            if n == l || n.starts_with(&format!("{l}_")) {
                return l;
            }
        }
        if n.starts_with("en") || n == "C" {
            return "en";
        }
    }
    "en"
}

fn table() -> &'static HashMap<&'static str, &'static str> {
    TABLE.get_or_init(|| {
        let src = match language() {
            "nl" => include_str!("../data/i18n/nl.json"),
            "fr" => include_str!("../data/i18n/fr.json"),
            "de" => include_str!("../data/i18n/de.json"),
            _ => "{}",
        };
        let map: HashMap<String, String> = serde_json::from_str(src).unwrap_or_default();
        map.into_iter().map(|(k, v)| (&*Box::leak(k.into_boxed_str()), &*Box::leak(v.into_boxed_str()))).collect()
    })
}

/// The text in the phone's language.
pub fn t(s: &'static str) -> &'static str {
    table().get(s).copied().unwrap_or(s)
}

/// A translated sentence with values: `{name}` placeholders, filled by name.
pub fn f(template: &'static str, args: &[(&str, &dyn std::fmt::Display)]) -> String {
    let mut out = t(template).to_string();
    for (name, value) in args {
        out = out.replace(&format!("{{{name}}}"), &value.to_string());
    }
    out
}

/// One or many: `{n}` is the number (French counts 0 and 1 as singular).
pub fn plural(n: i64, one: &'static str, other: &'static str, args: &[(&str, &dyn std::fmt::Display)]) -> String {
    let single = if language() == "fr" { n == 0 || n == 1 } else { n == 1 };
    let mut a: Vec<(&str, &dyn std::fmt::Display)> = vec![("n", &n)];
    a.extend_from_slice(args);
    f(if single { one } else { other }, &a)
}

/// Marks a text for translation where it's translated later with t() (scripts/i18n.py collects it).
pub const fn n_(s: &'static str) -> &'static str {
    s
}

/// Texts from the protocol core (src/bw) and the server, translated when shown.
#[allow(dead_code)]
pub const CORE_TEXTS: &[&str] = &[
    n_("couldn't download"),
    n_("couldn't reach the server"),
    n_("couldn't upload"),
    n_("item not found"),
    n_("locked"),
    n_("no access token in the answer"),
    n_("no download address"),
    n_("no e-mail address in the profile"),
    n_("not a valid server address"),
    n_("pick a file"),
    n_("pick at least one collection"),
    n_("server address missing"),
    n_("signed out: log in again"),
    n_("the server asked for more than the API key"),
    n_("the server didn't accept the attachment"),
    n_("the server didn't accept the file"),
    n_("the server didn't return the folder"),
    n_("the server didn't return the item"),
    n_("the server didn't return the Send"),
    n_("the server's answer isn't a vault"),
    n_("the server sent no account key"),
    n_("the server sent no account key (is this an SSO or key-connector account?)"),
    n_("the server wants you to log in again"),
    n_("this account must sign in with SSO, which VaultCtrl doesn't support"),
    n_("this key no longer opens the vault: use the master password"),
    n_("use https:// (plain http only for this device itself, 127.0.0.1)"),
    n_("wrong master password"),
    n_("wrong PIN"),
    n_("your session ended: log in again"),
    n_("unreadable encrypted value"),
    n_("wrong key or changed data (MAC mismatch)"),
    n_("decryption failed"),
    n_("encrypted value doesn't match the key type"),
    n_("this account uses Bitwarden's new (v2) encryption, which VaultCtrl doesn't support yet"),
    n_("the server's key derivation settings are outside Bitwarden's limits"),
    n_("RSA decryption failed"),
    n_("Username or password is incorrect. Try again"),
    n_("Please update your app to continue using Bitwarden"),
    n_("Invalid TOTP code"),
    n_("Email 2FA is disabled"),
];

/// A message (from the core or the server) in the phone's language when it's a known one.
pub fn tr(s: &str) -> String {
    match table().get(s) {
        Some(x) => x.to_string(),
        None => s.to_string(),
    }
}

/// An error for people: each part of its chain translated, the first letter capitalised.
pub fn err(e: &anyhow::Error) -> String {
    let text = format!("{e:#}");
    // The HTTP library's own detail (URLs, "client error (SendRequest)", …) means nothing to you:
    // only what VaultCtrl says about it.
    let raw = ["error sending request", "client error", "error decoding", "error following redirect", "operation timed out", "dns error", "tcp connect error", "connection closed", "invalid certificate"];
    let mut out: Vec<String> = text.split(": ").take_while(|s| !raw.iter().any(|r| s.starts_with(r))).map(tr).collect();
    if out.is_empty() {
        out.push(tr("couldn't reach the server"));
    }
    if let Some(first) = out.first_mut() {
        let mut c = first.chars();
        if let Some(f0) = c.next() {
            *first = f0.to_uppercase().collect::<String>() + c.as_str();
        }
    }
    // Bitwarden refuses older clients for "v2" accounts with this message: say why instead.
    if text.contains("update your app") {
        return tr("this account uses Bitwarden's new (v2) encryption, which VaultCtrl doesn't support yet");
    }
    out.join(": ")
}

#[cfg(test)]
mod err_tests {
    #[test]
    fn http_detail_is_left_out() {
        let e = anyhow::anyhow!("error sending request for url (http://127.0.0.1:1/x): client error (SendRequest): connection closed before message completed").context("couldn't reach the server");
        assert_eq!(super::err(&e), "Couldn't reach the server");
        let e = anyhow::anyhow!("error sending request for url (http://x/)");
        assert_eq!(super::err(&e), "Couldn't reach the server");
        let e = anyhow::anyhow!("rate limited");
        assert_eq!(super::err(&e), "Rate limited");
    }
}

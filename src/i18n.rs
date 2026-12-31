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
    n_("the server's answer is another account's vault"),
    n_("the server says this vault is empty, and there is a saved copy already"),
    n_("the server says this vault is empty, and the offline copy can't be read now"),
    n_("the server says this vault is empty, and a copy couldn't be saved"),
    n_("the encryption key of this account was changed on another device"),
    n_("the saved copy can't be opened now"),
    n_("the server's answer wasn't understood"),
    n_("no answer from the server, so it isn't sure whether this was done. Sync, then check"),
    n_("the server didn't get it. Try again"),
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

/// "the server answered 502 Bad Gateway" split into its sentence and the status.
fn answered(s: &str) -> Option<(&'static str, &str)> {
    [n_("the server answered {status}"), n_("the storage answered {status}")].into_iter().find_map(|t| Some((t, s.strip_prefix(t.strip_suffix("{status}")?)?)))
}

const SENT_ON: &str = n_("the server sent this change on to another address ({host}), so it wasn't carried out. Check the server address in VaultCtrl");

/// The host in [SENT_ON]'s sentence.
fn sent_on(s: &str) -> Option<&str> {
    let (a, b) = SENT_ON.split_once("{host}")?;
    s.strip_prefix(a)?.strip_suffix(b)
}

/// One part of an error's chain in the phone's language.
fn part(s: &str) -> String {
    if let Some(host) = sent_on(s) {
        return tr(SENT_ON).replace("{host}", host);
    }
    match answered(s) {
        Some((t, status)) => tr(t).replace("{status}", status),
        None => tr(s),
    }
}

/// An error for people: each part of its chain translated, the first letter capitalised.
pub fn err(e: &anyhow::Error) -> String {
    let text = format!("{e:#}");
    // The HTTP library's own detail (URLs, "client error (SendRequest)", …) means nothing to you:
    // only what VaultCtrl says about it.
    let raw = ["error sending request", "client error", "error decoding", "error following redirect", "operation timed out", "dns error", "tcp connect error", "connection closed", "invalid certificate"];
    let mut out: Vec<String> = text.split(": ").take_while(|s| !raw.iter().any(|r| s.starts_with(r))).map(part).collect();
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

/// "Couldn't save: …"; only the message itself when it isn't sure whether it was done.
pub fn failed(what: &str, e: &anyhow::Error) -> String {
    if e.is::<vaultcore::bw::api::Unsure>() { err(e) } else { what.replace("{error}", &err(e)) }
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
        let e = anyhow::anyhow!("the server answered 502 Bad Gateway").context("couldn't sync");
        assert_eq!(super::err(&e), "Couldn't sync: the server answered 502 Bad Gateway");
    }

    /// The status isn't part of the text that is looked up.
    #[test]
    fn a_status_keeps_the_sentence() {
        assert_eq!(super::answered("the server answered 502 Bad Gateway"), Some(("the server answered {status}", "502 Bad Gateway")));
        assert_eq!(super::answered("the storage answered 403"), Some(("the storage answered {status}", "403")));
        assert_eq!(super::answered("the server didn't return the item"), None);
        assert_eq!(super::sent_on(&super::SENT_ON.replace("{host}", "127.0.0.1")), Some("127.0.0.1"));
    }
}

/// A date in the phone's language: GLib's %a, %A, %b, %B and %x come from the C library, which on
/// postmarketOS (musl) only knows English, so the names (and %x's order) come from here.
pub fn format_date(d: &gtk::glib::DateTime, fmt: &str) -> String {
    const DAYS: [[&str; 7]; 4] = [
        ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"],
        ["maandag", "dinsdag", "woensdag", "donderdag", "vrijdag", "zaterdag", "zondag"],
        ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"],
        ["Montag", "Dienstag", "Mittwoch", "Donnerstag", "Freitag", "Samstag", "Sonntag"],
    ];
    const DAYS_SHORT: [[&str; 7]; 4] = [
        ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
        ["ma", "di", "wo", "do", "vr", "za", "zo"],
        ["lun.", "mar.", "mer.", "jeu.", "ven.", "sam.", "dim."],
        ["Mo.", "Di.", "Mi.", "Do.", "Fr.", "Sa.", "So."],
    ];
    const MONTHS: [[&str; 12]; 4] = [
        ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"],
        ["januari", "februari", "maart", "april", "mei", "juni", "juli", "augustus", "september", "oktober", "november", "december"],
        ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août", "septembre", "octobre", "novembre", "décembre"],
        ["Januar", "Februar", "März", "April", "Mai", "Juni", "Juli", "August", "September", "Oktober", "November", "Dezember"],
    ];
    const MONTHS_SHORT: [[&str; 12]; 4] = [
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
        ["jan", "feb", "mrt", "apr", "mei", "jun", "jul", "aug", "sep", "okt", "nov", "dec"],
        ["janv.", "févr.", "mars", "avr.", "mai", "juin", "juil.", "août", "sept.", "oct.", "nov.", "déc."],
        ["Jan.", "Feb.", "März", "Apr.", "Mai", "Juni", "Juli", "Aug.", "Sept.", "Okt.", "Nov.", "Dez."],
    ];
    const NUMERIC: [&str; 4] = ["%d/%m/%Y", "%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y"];
    let l = match language() {
        "nl" => 1,
        "fr" => 2,
        "de" => 3,
        _ => 0,
    };
    let wd = (d.day_of_week().clamp(1, 7) - 1) as usize;
    let mo = (d.month().clamp(1, 12) - 1) as usize;
    let mut out = String::new();
    let mut rest = fmt;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        // GLib's modifiers (%-d, %_H, %Ob, …) go with the conversion after them.
        let mut spec_len = rest[i + 1..].chars().next().map(char::len_utf8).unwrap_or(0);
        if rest[i + 1..].starts_with(['-', '_', '0', 'O', 'E']) {
            spec_len += rest[i + 2..].chars().next().map(char::len_utf8).unwrap_or(0);
        }
        let full = &rest[i + 1..i + 1 + spec_len];
        let spec = full.chars().last();
        let name = match spec {
            Some('a') => Some(DAYS_SHORT[l][wd]),
            Some('A') => Some(DAYS[l][wd]),
            Some('b') => Some(MONTHS_SHORT[l][mo]),
            Some('B') => Some(MONTHS[l][mo]),
            _ => None,
        };
        match (name, spec) {
            (Some(n), _) => out.push_str(n),
            // GLib pads %e with a figure space (U+2007), which shows as a wide gap.
            (None, Some('e')) if full == "e" => out.push_str(&d.day_of_month().to_string()),
            (None, Some('x')) => out.push_str(&d.format(NUMERIC[l]).map(|s| s.to_string()).unwrap_or_default()),
            (None, Some(_)) => out.push_str(&d.format(&format!("%{full}")).map(|s| s.to_string()).unwrap_or_default()),
            (None, None) => out.push('%'),
        }
        rest = &rest[i + 1 + spec_len..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod date_tests {
    #[test]
    fn formats_dates() {
        let d = gtk::glib::DateTime::from_utc(2026, 12, 14, 9, 5, 0.0).unwrap();
        // English (tests run without a translation table): names from the table, the rest from GLib.
        assert_eq!(super::format_date(&d, "%a %-d %b %Y, %H:%M"), "Mon 14 Dec 2026, 09:05");
        assert_eq!(super::format_date(&d, "%A %e %B"), "Monday 14 December");
        assert_eq!(super::format_date(&d, "%x"), "14/12/2026");
        assert_eq!(super::format_date(&d, "100%"), "100%");
    }
}

// SPDX-License-Identifier: GPL-3.0-only
//! Vault health (Bitwarden's reports): weak passwords, reused passwords, exposed passwords (Have I
//! Been Pwned, k-anonymity: only the first 5 characters of the SHA-1 leave the phone, with padding
//! so the answer's size says nothing), and websites still on plain http://.
//!
//! The strength estimate is a small zxcvbn-like scorer (0-4, weak at 2 or less, as Bitwarden): the
//! character classes give the raw size, then common passwords, dictionary words, repeats, runs,
//! keyboard rows and the account's own name or e-mail take most of it away again.

use std::collections::HashMap;

use sha1::{Digest, Sha1};

use super::model::{Item, LOGIN};

const COMMON: &[&str] = &[
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234", "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football", "monkey", "letmein", "696969", "shadow", "master", "666666", "qwertyuiop", "123321",
    "mustang", "1234567890", "michael", "654321", "superman", "1qaz2wsx", "7777777", "121212", "000000", "qazwsx", "123qwe", "killer", "trustno1", "jordan", "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster", "soccer", "harley", "batman",
    "andrew", "tigger", "sunshine", "iloveyou", "2000", "charlie", "robert", "thomas", "hockey", "ranger", "daniel", "starwars", "klaster", "112233", "george", "computer", "michelle", "jessica", "pepper", "1111", "zxcvbn", "555555", "11111111",
    "131313", "freedom", "777777", "pass", "maggie", "159753", "aaaaaa", "ginger", "princess", "joshua", "cheese", "amanda", "summer", "love", "ashley", "nicole", "chelsea", "biteme", "matthew", "access", "yankees", "987654321", "dallas",
    "austin", "thunder", "taylor", "matrix", "welcome", "admin", "passw0rd", "p@ssw0rd", "password1", "password123", "qwerty123", "azerty", "wachtwoord", "motdepasse", "passwort", "hallo123", "bonjour", "welkom", "geheim", "changeme",
];

const ROWS: &[&str] = &["qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop", "qsdfghjklm", "wxcvbn", "qwertzuiop", "yxcvbnm", "1234567890", "0987654321"];

fn bits(len: usize, pool: f64) -> f64 {
    len as f64 * pool.log2()
}

/// 0 (very weak) to 4 (strong). `user_inputs`: the account's e-mail, the item's username and name.
pub fn score(password: &str, user_inputs: &[&str]) -> u8 {
    if password.is_empty() {
        return 0;
    }
    let lower = password.to_lowercase();
    let stripped: String = lower.trim_end_matches(|c: char| c.is_ascii_digit() || "!@#$%^&*.?".contains(c)).to_string();
    if COMMON.contains(&lower.as_str()) || COMMON.contains(&stripped.as_str()) {
        return 0;
    }
    let chars: Vec<char> = password.chars().collect();
    let mut pool = 0.0f64;
    if chars.iter().any(|c| c.is_ascii_lowercase()) {
        pool += 26.0;
    }
    if chars.iter().any(|c| c.is_ascii_uppercase()) {
        pool += 26.0;
    }
    if chars.iter().any(|c| c.is_ascii_digit()) {
        pool += 10.0;
    }
    if chars.iter().any(|c| c.is_ascii_punctuation() || *c == ' ') {
        pool += 33.0;
    }
    if chars.iter().any(|c| !c.is_ascii()) {
        pool += 100.0;
    }
    // Characters that add nothing: repeats and runs (aaaa, abcd, 4321) and keyboard rows count once.
    let mut effective = 0usize;
    for i in 0..chars.len() {
        let rep = i > 0 && chars[i] == chars[i - 1];
        let run = i > 0 && ((chars[i] as i32 - chars[i - 1] as i32).abs() == 1);
        let row = i >= 2 && ROWS.iter().any(|r| r.contains(&lower.chars().skip(i - 2).take(3).collect::<String>()));
        if !(rep || run || row) {
            effective += 1;
        }
    }
    let mut entropy = bits(effective.max(1), pool.max(10.0));
    // Dictionary words (4+ letters) cost roughly 13 bits each instead of their letters.
    let mut covered = 0usize;
    for w in super::generator::words().filter(|w| w.len() >= 4) {
        if lower.contains(w) {
            covered = covered.max(w.len());
        }
    }
    for c in COMMON.iter().filter(|c| c.len() >= 4) {
        if lower.contains(c) {
            covered = covered.max(c.len());
        }
    }
    for u in user_inputs {
        let u = u.to_lowercase();
        let local = u.split('@').next().unwrap_or("");
        for part in [u.as_str(), local] {
            if part.len() >= 3 && lower.contains(part) {
                covered = covered.max(part.len());
            }
        }
    }
    if covered > 0 {
        entropy -= bits(covered.min(effective), pool.max(10.0));
        entropy += 13.0;
    }
    match entropy {
        e if e < 28.0 => 0,
        e if e < 36.0 => 1,
        e if e < 60.0 => 2,
        e if e < 80.0 => 3,
        _ => 4,
    }
}

pub fn weak(password: &str, user_inputs: &[&str]) -> bool {
    !password.is_empty() && score(password, user_inputs) <= 2
}

fn live_logins(items: &[Item]) -> impl Iterator<Item = &Item> {
    items.iter().filter(|i| i.kind == LOGIN && i.deleted.is_none() && !i.login.password.is_empty() && i.view_password)
}

/// Item ids with a weak password, with their score.
pub fn weak_items(items: &[Item], email: &str) -> Vec<(String, u8)> {
    live_logins(items)
        .filter_map(|i| {
            let s = score(&i.login.password, &[email, &i.login.username, &i.name]);
            (s <= 2).then(|| (i.id.clone(), s))
        })
        .collect()
}

/// Item ids whose password is used more than once, with how often.
pub fn reused_items(items: &[Item]) -> Vec<(String, usize)> {
    let mut count: HashMap<&str, usize> = HashMap::new();
    for i in live_logins(items) {
        *count.entry(i.login.password.as_str()).or_default() += 1;
    }
    live_logins(items).filter_map(|i| count.get(i.login.password.as_str()).filter(|n| **n > 1).map(|n| (i.id.clone(), *n))).collect()
}

/// Item ids with a website on plain http://.
pub fn unsecured_items(items: &[Item]) -> Vec<String> {
    items.iter().filter(|i| i.kind == LOGIN && i.deleted.is_none() && i.login.uris.iter().any(|u| u.uri.trim().to_lowercase().starts_with("http://"))).map(|i| i.id.clone()).collect()
}

/// SHA-1 in upper-case hex, split into the 5-character prefix that is sent and the rest.
pub fn hibp_parts(password: &str) -> (String, String) {
    let h: String = Sha1::digest(password.as_bytes()).iter().map(|b| format!("{b:02X}")).collect();
    (h[..5].to_string(), h[5..].to_string())
}

/// How often Have I Been Pwned has seen `password` (0: never).
pub async fn pwned_count(http: &reqwest::Client, password: &str) -> anyhow::Result<u64> {
    let (prefix, suffix) = hibp_parts(password);
    let body = http.get(format!("https://api.pwnedpasswords.com/range/{prefix}")).header("Add-Padding", "true").send().await?.error_for_status()?.text().await?;
    Ok(count_in_range(&body, &suffix))
}

pub fn count_in_range(body: &str, suffix: &str) -> u64 {
    body.lines().find_map(|l| {
        let (s, n) = l.trim().split_once(':')?;
        if s.eq_ignore_ascii_case(suffix) { n.trim().parse().ok() } else { None }
    })
    .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores() {
        assert_eq!(score("password", &[]), 0);
        assert_eq!(score("Password123!", &[]), 0);
        assert!(score("qwertyuiop", &[]) <= 1);
        assert!(weak("alexsmith2024", &["alex.smith@example.org", "alexsmith"]));
        assert!(score("correct-horse-battery-staple-orbit", &[]) >= 3);
        assert!(score("9#vQm!2xR@7pLz&4", &[]) >= 4);
        assert!(!weak("", &[]));
    }

    #[test]
    fn hibp() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (p, s) = hibp_parts("password");
        assert_eq!(p, "5BAA6");
        assert_eq!(s, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:10434004\r\n";
        assert_eq!(count_in_range(body, &s), 10434004);
        assert_eq!(count_in_range(body, "FFFF"), 0);
    }
}

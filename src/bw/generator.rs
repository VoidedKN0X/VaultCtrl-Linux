// SPDX-License-Identifier: GPL-3.0-only
//! The generator with Bitwarden's options (bitwarden-generators): passwords (length 5-128, A-Z,
//! a-z, 0-9, !@#$%^&*, minimum numbers and special characters, avoid ambiguous characters),
//! passphrases from EFF's long word list (3-20 words, separator, capitalise, include a number) and
//! usernames (random word, plus-addressed e-mail, catch-all e-mail). Randomness: the OS (OsRng).

use rand::Rng;
use rand::seq::SliceRandom;
use serde::{Deserialize, Serialize};

static WORDS: &str = include_str!("../../data/eff-large-wordlist.txt");

pub fn words() -> impl Iterator<Item = &'static str> {
    WORDS.lines().filter(|l| !l.is_empty())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Options {
    /// "password", "passphrase" or "username".
    pub kind: String,
    pub length: u32,
    pub upper: bool,
    pub lower: bool,
    pub numbers: bool,
    pub special: bool,
    pub min_numbers: u32,
    pub min_special: u32,
    pub avoid_ambiguous: bool,
    pub words: u32,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
    /// "word", "plus" or "catchall".
    pub username_kind: String,
    pub username_capitalize: bool,
    pub username_number: bool,
    pub email: String,
    pub domain: String,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            kind: "password".into(),
            length: 14,
            upper: true,
            lower: true,
            numbers: true,
            special: false,
            min_numbers: 1,
            min_special: 0,
            avoid_ambiguous: false,
            words: 6,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
            username_kind: "word".into(),
            username_capitalize: false,
            username_number: false,
            email: String::new(),
            domain: String::new(),
        }
    }
}

pub const MIN_LENGTH: u32 = 5;
pub const MAX_LENGTH: u32 = 128;
pub const MIN_WORDS: u32 = 3;
pub const MAX_WORDS: u32 = 20;

/// A password with these options. The length grows to fit the minimums, as in Bitwarden.
pub fn password(o: &Options) -> String {
    let (upper, lower, digits): (&str, &str, &str) = if o.avoid_ambiguous {
        ("ABCDEFGHJKLMNPQRSTUVWXYZ", "abcdefghijkmnopqrstuvwxyz", "23456789")
    } else {
        ("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789")
    };
    let special = "!@#$%^&*";
    let mut upper_on = o.upper;
    let lower_on = o.lower || (!o.upper && !o.numbers && !o.special);
    if !lower_on && !o.upper && !o.numbers && !o.special {
        upper_on = true;
    }
    let min_numbers = if o.numbers { o.min_numbers.max(1) } else { 0 };
    let min_special = if o.special { o.min_special.max(1) } else { 0 };
    let min_upper = u32::from(upper_on);
    let min_lower = u32::from(lower_on);
    let length = o.length.clamp(MIN_LENGTH, MAX_LENGTH).max(min_numbers + min_special + min_upper + min_lower);
    let mut all = String::new();
    let mut sets: Vec<&str> = vec![];
    for _ in 0..min_upper {
        sets.push(upper);
    }
    for _ in 0..min_lower {
        sets.push(lower);
    }
    for _ in 0..min_numbers {
        sets.push(digits);
    }
    for _ in 0..min_special {
        sets.push(special);
    }
    if upper_on {
        all.push_str(upper);
    }
    if lower_on {
        all.push_str(lower);
    }
    if o.numbers {
        all.push_str(digits);
    }
    if o.special {
        all.push_str(special);
    }
    while (sets.len() as u32) < length {
        sets.push(&all);
    }
    let mut rng = rand::rngs::OsRng;
    sets.shuffle(&mut rng);
    sets.iter()
        .map(|s| {
            let b = s.as_bytes();
            b[rng.gen_range(0..b.len())] as char
        })
        .collect()
}

fn capitalize(w: &str) -> String {
    let mut c = w.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

pub fn passphrase(o: &Options) -> String {
    let list: Vec<&str> = words().collect();
    let mut rng = rand::rngs::OsRng;
    let n = o.words.clamp(MIN_WORDS, MAX_WORDS) as usize;
    let mut ws: Vec<String> = (0..n).map(|_| list[rng.gen_range(0..list.len())].to_string()).collect();
    if o.capitalize {
        ws = ws.iter().map(|w| capitalize(w)).collect();
    }
    if o.include_number {
        let i = rng.gen_range(0..ws.len());
        ws[i].push_str(&rng.gen_range(0..10).to_string());
    }
    ws.join(&o.separator.chars().take(1).collect::<String>())
}

fn random_chars(n: usize) -> String {
    let set = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rngs::OsRng;
    (0..n).map(|_| set[rng.gen_range(0..set.len())] as char).collect()
}

pub fn username(o: &Options) -> String {
    let mut rng = rand::rngs::OsRng;
    match o.username_kind.as_str() {
        "plus" => {
            let email = o.email.trim();
            match email.split_once('@') {
                Some((local, domain)) if !local.is_empty() && !domain.is_empty() => format!("{local}+{}@{domain}", random_chars(8)),
                _ => String::new(),
            }
        }
        "catchall" => {
            let d = o.domain.trim().trim_start_matches('@');
            if d.is_empty() { String::new() } else { format!("{}@{d}", random_chars(8)) }
        }
        _ => {
            let list: Vec<&str> = words().collect();
            let mut w = list[rng.gen_range(0..list.len())].to_string();
            if o.username_capitalize {
                w = capitalize(&w);
            }
            if o.username_number {
                w.push_str(&format!("{:04}", rng.gen_range(0..10_000)));
            }
            w
        }
    }
}

pub fn generate(o: &Options) -> String {
    match o.kind.as_str() {
        "passphrase" => passphrase(o),
        "username" => username(o),
        _ => password(o),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_rules() {
        let o = Options { length: 20, special: true, min_numbers: 3, min_special: 2, avoid_ambiguous: true, ..Default::default() };
        for _ in 0..200 {
            let p = password(&o);
            assert_eq!(p.chars().count(), 20);
            assert!(p.chars().filter(|c| c.is_ascii_digit()).count() >= 3);
            assert!(p.chars().filter(|c| "!@#$%^&*".contains(*c)).count() >= 2);
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(!p.chars().any(|c| "IlO01".contains(c)));
        }
        let o = Options { length: 5, upper: false, lower: false, numbers: true, special: false, min_numbers: 9, ..Default::default() };
        let p = password(&o);
        assert_eq!(p.len(), 9);
        assert!(p.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn passphrase_rules() {
        assert_eq!(words().count(), 7776);
        let o = Options { words: 4, separator: "_".into(), capitalize: true, include_number: true, ..Default::default() };
        let p = passphrase(&o);
        let parts: Vec<&str> = p.split('_').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts.iter().all(|w| w.chars().next().unwrap().is_uppercase()));
        assert_eq!(p.chars().filter(|c| c.is_ascii_digit()).count(), 1);
    }

    #[test]
    fn usernames() {
        let o = Options { username_kind: "plus".into(), email: "alex@example.org".into(), ..Default::default() };
        let u = username(&o);
        assert!(u.starts_with("alex+") && u.ends_with("@example.org"));
        let o = Options { username_kind: "catchall".into(), domain: "example.org".into(), ..Default::default() };
        assert!(username(&o).ends_with("@example.org"));
    }
}

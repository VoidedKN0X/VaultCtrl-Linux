// SPDX-License-Identifier: GPL-3.0-only
//! Verification codes (TOTP, RFC 6238) from an item's authenticator key, as Bitwarden reads it
//! (totp.service.ts / bitwarden-vault totp.rs): a bare Base32 secret, an `otpauth://totp/…` URI with
//! secret, algorithm (SHA1, SHA256, SHA512), digits (1-10) and period, or `steam://SECRET` (Steam
//! Guard: 5 characters from Steam's alphabet).

use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Totp {
    pub secret: Zeroizing<Vec<u8>>,
    pub algorithm: Algorithm,
    pub digits: u32,
    pub period: u64,
    pub steam: bool,
    /// From the otpauth label: "Issuer:account".
    pub issuer: String,
    pub account: String,
}

const STEAM_CHARS: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

/// RFC 4648 Base32 without padding requirements; spaces and dashes ignored, case-insensitive.
pub fn base32(s: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut n = 0u32;
    let mut out = Vec::new();
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=') {
        let v = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return None,
        };
        bits = (bits << 5) | v;
        n += 5;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Totp {
    pub fn parse(key: &str) -> Option<Totp> {
        let key = key.trim();
        if key.is_empty() {
            return None;
        }
        let mut t = Totp { secret: Zeroizing::new(vec![]), algorithm: Algorithm::Sha1, digits: 6, period: 30, steam: false, issuer: String::new(), account: String::new() };
        let lower = key.to_ascii_lowercase();
        if lower.starts_with("otpauth://") {
            let rest = &key["otpauth://".len()..];
            let (_kind, rest) = rest.split_once('/')?;
            let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
            let label = percent_decode(label);
            match label.split_once(':') {
                Some((i, a)) => {
                    t.issuer = i.trim().to_string();
                    t.account = a.trim().to_string();
                }
                None => t.account = label.trim().to_string(),
            }
            let mut secret = None;
            for kv in query.split('&') {
                let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
                let v = percent_decode(v);
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret = base32(&v),
                    "digits" => t.digits = v.parse().ok().filter(|d| (1..=10).contains(d)).unwrap_or(6),
                    "period" => t.period = v.parse().ok().filter(|p| *p > 0).unwrap_or(30),
                    "algorithm" => {
                        t.algorithm = match v.to_ascii_uppercase().as_str() {
                            "SHA256" => Algorithm::Sha256,
                            "SHA512" => Algorithm::Sha512,
                            _ => Algorithm::Sha1,
                        }
                    }
                    "issuer" if !v.is_empty() => t.issuer = v.trim().to_string(),
                    _ => {}
                }
            }
            if t.issuer.eq_ignore_ascii_case("steam") {
                t.steam = true;
                t.digits = 5;
            }
            t.secret = Zeroizing::new(secret?);
        } else if lower.starts_with("steam://") {
            t.steam = true;
            t.digits = 5;
            t.secret = Zeroizing::new(base32(&key["steam://".len()..])?);
        } else {
            t.secret = Zeroizing::new(base32(key)?);
        }
        Some(t)
    }

    /// The code for Unix time `now`, and the seconds it stays valid.
    pub fn code_at(&self, now: u64) -> (String, u64) {
        let counter = now / self.period;
        let msg = counter.to_be_bytes();
        let h: Vec<u8> = match self.algorithm {
            Algorithm::Sha1 => {
                let mut m = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&self.secret).expect("any length");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha256 => {
                let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(&self.secret).expect("any length");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
            Algorithm::Sha512 => {
                let mut m = <Hmac<sha2::Sha512> as Mac>::new_from_slice(&self.secret).expect("any length");
                m.update(&msg);
                m.finalize().into_bytes().to_vec()
            }
        };
        let off = (h[h.len() - 1] & 0x0f) as usize;
        let bin = ((h[off] as u32 & 0x7f) << 24) | ((h[off + 1] as u32) << 16) | ((h[off + 2] as u32) << 8) | h[off + 3] as u32;
        let code = if self.steam {
            let mut v = bin;
            (0..5)
                .map(|_| {
                    let c = STEAM_CHARS[(v % STEAM_CHARS.len() as u32) as usize] as char;
                    v /= STEAM_CHARS.len() as u32;
                    c
                })
                .collect()
        } else {
            let m = 10u64.pow(self.digits);
            format!("{:0width$}", bin as u64 % m, width = self.digits as usize)
        };
        (code, self.period - now % self.period)
    }

    pub fn code(&self) -> (String, u64) {
        self.code_at(super::api::now().max(0) as u64)
    }
}

/// "123 456" for reading; Steam codes stay as they are.
pub fn spaced(code: &str) -> String {
    if code.len() < 6 || code.chars().any(|c| !c.is_ascii_digit()) {
        return code.to_string();
    }
    let half = code.len() / 2;
    format!("{} {}", &code[..half], &code[half..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B, 8 digits.
        let s1 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
        let t = Totp::parse(s1).unwrap();
        assert_eq!(t.code_at(59).0, "94287082");
        assert_eq!(t.code_at(1111111109).0, "07081804");
        let s256 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&digits=8&algorithm=SHA256";
        assert_eq!(Totp::parse(s256).unwrap().code_at(59).0, "46119246");
        let s512 = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&digits=8&algorithm=SHA512";
        assert_eq!(Totp::parse(s512).unwrap().code_at(59).0, "90693936");
    }

    #[test]
    fn plain_and_labels() {
        let t = Totp::parse("JBSW Y3DP EHPK 3PXP").unwrap();
        assert_eq!(t.digits, 6);
        assert_eq!(t.code_at(0).1, 30);
        let t = Totp::parse("otpauth://totp/ACME%20Co:alex%40example.org?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&period=60").unwrap();
        assert_eq!(t.issuer, "ACME Co");
        assert_eq!(t.account, "alex@example.org");
        assert_eq!(t.period, 60);
        assert!(Totp::parse("not base32 !").is_none());
        let s = Totp::parse("steam://JBSWY3DPEHPK3PXP").unwrap();
        let (c, _) = s.code_at(1_700_000_000);
        assert_eq!(c.len(), 5);
        assert!(c.bytes().all(|b| STEAM_CHARS.contains(&b)));
        assert_eq!(spaced("123456"), "123 456");
    }
}

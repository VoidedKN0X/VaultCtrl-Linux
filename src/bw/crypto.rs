// SPDX-License-Identifier: GPL-3.0-only
//! Bitwarden's cryptography, as the official clients and the Bitwarden SDK do it
//! (bitwarden-crypto: master_key.rs, kdf.rs, enc_string/, shareable_key.rs):
//!
//! - **KDF**: the master key is PBKDF2-HMAC-SHA256(password, lower-cased e-mail, iterations), or
//!   Argon2id(password, SHA-256(lower-cased e-mail), m, t, p), with the parameters the server gives.
//! - **Master password hash** sent to the server: PBKDF2-HMAC-SHA256(master key, password, 1 round)
//!   (2 rounds for the hash kept on the device to check the master password again).
//! - **Stretched master key**: HKDF-Expand-SHA256(master key, "enc") ‖ HKDF-Expand(…, "mac").
//! - **Cipher strings** ("EncString"): `2.iv|data|mac` is AES-256-CBC (PKCS#7) with
//!   HMAC-SHA256(mac key, iv ‖ data), checked in constant time before anything is decrypted;
//!   `0.iv|data` is the old AES-256-CBC without a MAC (only with a 32-byte key, as in the SDK);
//!   `3`/`4` (and the old `5`/`6`) are RSA-2048-OAEP with SHA-256/SHA-1, for organisation keys.
//! - **Encrypted files** (attachments, Send files): one byte type 2, 16 bytes IV, 32 bytes MAC, data.
//! - **Send keys**: HKDF-Expand(HMAC-SHA256("bitwarden-send", 16-byte secret), "send", 64).
//!
//! Every key lives in [`SymKey`], which wipes itself when dropped. Nothing here logs anything.

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Not a cipher string we understand.
    Parse,
    /// The MAC didn't match: wrong key or the data was changed.
    Mac,
    /// AES or padding failed.
    Decrypt,
    /// The cipher string type doesn't fit the key (e.g. type 0 with a MAC key).
    WrongKey,
    /// Account encryption Bitwarden calls "v2" (COSE, type 7), which VaultCtrl doesn't support.
    Unsupported,
    /// KDF parameters below Bitwarden's minimums or absurdly high.
    BadKdf,
    Rsa,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CryptoError::Parse => "unreadable encrypted value",
            CryptoError::Mac => "wrong key or changed data (MAC mismatch)",
            CryptoError::Decrypt => "decryption failed",
            CryptoError::WrongKey => "encrypted value doesn't match the key type",
            CryptoError::Unsupported => "this account uses Bitwarden's new (v2) encryption, which VaultCtrl doesn't support yet",
            CryptoError::BadKdf => "the server's key derivation settings are outside Bitwarden's limits",
            CryptoError::Rsa => "RSA decryption failed",
        })
    }
}

impl std::error::Error for CryptoError {}

pub type Result<T> = std::result::Result<T, CryptoError>;

pub fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

pub fn unb64(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD.decode(s.trim()).map_err(|_| CryptoError::Parse)
}

pub fn b64url(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64url(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim().trim_end_matches('=')).map_err(|_| CryptoError::Parse)
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

// ---------------------------------------------------------------------------------------- keys

/// A symmetric key: AES-256 key plus (for every key made since 2017) an HMAC-SHA256 key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymKey {
    pub enc: [u8; 32],
    pub mac: Option<[u8; 32]>,
}

impl std::fmt::Debug for SymKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymKey(…)")
    }
}

impl SymKey {
    /// 64 bytes (enc ‖ mac) or 32 bytes (the old AES-only keys). Longer ones are COSE keys (v2).
    pub fn from_bytes(b: &[u8]) -> Result<SymKey> {
        match b.len() {
            64 => {
                let mut k = SymKey { enc: [0; 32], mac: Some([0; 32]) };
                k.enc.copy_from_slice(&b[..32]);
                if let Some(m) = k.mac.as_mut() {
                    m.copy_from_slice(&b[32..]);
                }
                Ok(k)
            }
            32 => {
                let mut k = SymKey { enc: [0; 32], mac: None };
                k.enc.copy_from_slice(b);
                Ok(k)
            }
            n if n > 64 => Err(CryptoError::Unsupported),
            _ => Err(CryptoError::WrongKey),
        }
    }

    /// A new random 64-byte key (item keys, Send keys after derivation, tests).
    pub fn generate() -> SymKey {
        let b = Zeroizing::new(random_bytes::<64>());
        SymKey::from_bytes(&b[..]).expect("64 bytes")
    }

    /// enc ‖ mac, the form keys are encrypted in.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(64));
        v.extend_from_slice(&self.enc);
        if let Some(m) = &self.mac {
            v.extend_from_slice(m);
        }
        v
    }

    /// HKDF-Expand the 32-byte KDF output into an enc and a mac key (stretch_key).
    pub fn stretch(master: &[u8; 32]) -> SymKey {
        let hk = hkdf::Hkdf::<Sha256>::from_prk(master).expect("32-byte PRK");
        let mut k = SymKey { enc: [0; 32], mac: Some([0; 32]) };
        hk.expand(b"enc", &mut k.enc).expect("32 bytes");
        if let Some(m) = k.mac.as_mut() {
            hk.expand(b"mac", m).expect("32 bytes");
        }
        k
    }

    /// The key of a Send or a shareable key: HKDF-Expand(HMAC-SHA256("bitwarden-{name}", secret), info, 64).
    pub fn shareable(secret: &[u8], name: &str, info: Option<&str>) -> SymKey {
        let mut prk_mac = <HmacSha256 as Mac>::new_from_slice(format!("bitwarden-{name}").as_bytes()).expect("any length");
        prk_mac.update(secret);
        let prk = Zeroizing::new(prk_mac.finalize().into_bytes().to_vec());
        let hk = hkdf::Hkdf::<Sha256>::from_prk(&prk).expect("32-byte PRK");
        let mut out = Zeroizing::new([0u8; 64]);
        hk.expand(info.unwrap_or("").as_bytes(), &mut out[..]).expect("64 bytes");
        SymKey::from_bytes(&out[..]).expect("64 bytes")
    }
}

// ---------------------------------------------------------------------------------------- KDF

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Kdf {
    Pbkdf2 { iterations: u32 },
    /// Memory in MiB, as Bitwarden counts it.
    Argon2id { iterations: u32, memory: u32, parallelism: u32 },
}

impl Kdf {
    /// From the server's numbers: kdf 0 = PBKDF2, 1 = Argon2id.
    pub fn from_server(kind: i64, iterations: Option<i64>, memory: Option<i64>, parallelism: Option<i64>) -> Kdf {
        let n = |v: Option<i64>, d: u32| v.and_then(|v| u32::try_from(v).ok()).unwrap_or(d);
        if kind == 1 {
            Kdf::Argon2id { iterations: n(iterations, 3), memory: n(memory, 64), parallelism: n(parallelism, 4) }
        } else {
            Kdf::Pbkdf2 { iterations: n(iterations, 600_000) }
        }
    }

    /// Bitwarden's minimums (so a hostile server can't make the hash easy to crack) and maximums (so it
    /// can't make the phone run out of memory or time). The SDK's limits.
    pub fn check(&self) -> Result<()> {
        let ok = match *self {
            Kdf::Pbkdf2 { iterations } => (5_000..=2_000_000).contains(&iterations),
            Kdf::Argon2id { iterations, memory, parallelism } => (2..=10).contains(&iterations) && (16..=1024).contains(&memory) && (1..=16).contains(&parallelism),
        };
        if ok { Ok(()) } else { Err(CryptoError::BadKdf) }
    }

    /// How hard these settings make guessing, to compare one with another: PBKDF2's rounds; every
    /// Argon2id setting counts as stronger than any PBKDF2 one.
    pub fn strength(&self) -> u64 {
        match *self {
            Kdf::Pbkdf2 { iterations } => iterations as u64,
            Kdf::Argon2id { iterations, memory, .. } => 10_000_000 + iterations as u64 * memory as u64,
        }
    }

    /// PBKDF2 under Bitwarden's current minimum of 600,000 rounds (old accounts keep what they had).
    pub fn is_weak(&self) -> bool {
        matches!(*self, Kdf::Pbkdf2 { iterations } if iterations < 600_000)
    }

    /// Derives 32 bytes from `secret` and `salt` (slow on purpose: call it off the main thread).
    pub fn derive(&self, secret: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        self.check()?;
        let mut out = Zeroizing::new([0u8; 32]);
        match *self {
            Kdf::Pbkdf2 { iterations } => pbkdf2::pbkdf2_hmac::<Sha256>(secret, salt, iterations, &mut out[..]),
            Kdf::Argon2id { iterations, memory, parallelism } => {
                let salt = Sha256::digest(salt);
                let params = argon2::Params::new(memory * 1024, iterations, parallelism, Some(32)).map_err(|_| CryptoError::BadKdf)?;
                let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
                a.hash_password_into(secret, &salt, &mut out[..]).map_err(|_| CryptoError::BadKdf)?;
            }
        }
        Ok(out)
    }
}

/// The master key: the KDF of the master password with the trimmed, lower-cased e-mail as salt.
pub fn master_key(password: &str, email: &str, kdf: &Kdf) -> Result<Zeroizing<[u8; 32]>> {
    kdf.derive(password.as_bytes(), email.trim().to_lowercase().as_bytes())
}

/// The master password hash: base64(PBKDF2-SHA256(master key, password, rounds)). 1 round for the
/// server, 2 for the copy kept to check the password on this device.
pub fn master_password_hash(master_key: &[u8; 32], password: &str, rounds: u32) -> String {
    let mut h = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(master_key, password.as_bytes(), rounds, &mut h[..]);
    b64(&h[..])
}

/// Compares two strings (hashes) in constant time.
pub fn same(a: &str, b: &str) -> bool {
    use subtle_eq::ct_eq;
    ct_eq(a.as_bytes(), b.as_bytes())
}

mod subtle_eq {
    /// Constant-time byte comparison (the length isn't secret).
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut d = 0u8;
        for (x, y) in a.iter().zip(b) {
            d |= x ^ y;
        }
        // Keep the optimiser from cutting the loop short.
        std::hint::black_box(d) == 0
    }
}

/// Decrypts the user key ("Key" from the server) with the master key: type 2 with the stretched
/// master key, the old type 0 with the master key itself.
pub fn decrypt_user_key(master: &[u8; 32], protected: &str) -> Result<SymKey> {
    let es = EncString::parse(protected)?;
    let bytes = match &es {
        EncString::AesCbc { .. } => es.decrypt_bytes(&SymKey::from_bytes(master)?)?,
        EncString::AesCbcHmac { .. } => es.decrypt_bytes(&SymKey::stretch(master))?,
        EncString::Rsa { .. } => return Err(CryptoError::WrongKey),
    };
    SymKey::from_bytes(&bytes)
}

/// Encrypts the user key with a key derived from a KDF (the master key or a PIN key), type 2.
pub fn protect_user_key(kdf_key: &[u8; 32], user_key: &SymKey) -> String {
    EncString::encrypt(&user_key.to_bytes(), &SymKey::stretch(kdf_key)).to_string()
}

// ---------------------------------------------------------------------------------------- cipher strings

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncString {
    /// Type 0: AES-256-CBC, no MAC (very old data).
    AesCbc { iv: [u8; 16], data: Vec<u8> },
    /// Type 2: AES-256-CBC with HMAC-SHA256.
    AesCbcHmac { iv: [u8; 16], mac: [u8; 32], data: Vec<u8> },
    /// Types 3-6: RSA-2048-OAEP (3, 5: SHA-256; 4, 6: SHA-1). 5 and 6 carry an unused MAC.
    Rsa { typ: u8, data: Vec<u8> },
}

impl EncString {
    pub fn parse(s: &str) -> Result<EncString> {
        let s = s.trim();
        let (typ, rest) = match s.split_once('.') {
            Some((t, r)) if t.len() == 1 => (t.parse::<u8>().map_err(|_| CryptoError::Parse)?, r),
            // Headerless strings from very old clients: 2 parts are type 0, 3 parts type 2.
            _ => (if s.split('|').count() == 3 { 2 } else { 0 }, s),
        };
        let parts: Vec<&str> = rest.split('|').collect();
        let iv16 = |p: &str| -> Result<[u8; 16]> { unb64(p)?.try_into().map_err(|_| CryptoError::Parse) };
        match (typ, parts.len()) {
            (0, 2) => Ok(EncString::AesCbc { iv: iv16(parts[0])?, data: unb64(parts[1])? }),
            (2, 3) => Ok(EncString::AesCbcHmac { iv: iv16(parts[0])?, data: unb64(parts[1])?, mac: unb64(parts[2])?.try_into().map_err(|_| CryptoError::Parse)? }),
            (3 | 4, 1) | (5 | 6, 2) => Ok(EncString::Rsa { typ, data: unb64(parts[0])? }),
            (7, _) => Err(CryptoError::Unsupported),
            _ => Err(CryptoError::Parse),
        }
    }

    /// Encrypts with a fresh random IV (always type 2).
    pub fn encrypt(plain: &[u8], key: &SymKey) -> EncString {
        let iv = random_bytes::<16>();
        let data = Aes256CbcEnc::new(&key.enc.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plain);
        let mac_key = key.mac.as_ref().expect("encrypting needs a key with a MAC part");
        let mut m = <HmacSha256 as Mac>::new_from_slice(mac_key).expect("any length");
        m.update(&iv);
        m.update(&data);
        let mac: [u8; 32] = m.finalize().into_bytes().into();
        EncString::AesCbcHmac { iv, mac, data }
    }

    pub fn encrypt_str(plain: &str, key: &SymKey) -> String {
        Self::encrypt(plain.as_bytes(), key).to_string()
    }

    pub fn decrypt_bytes(&self, key: &SymKey) -> Result<Zeroizing<Vec<u8>>> {
        match (self, &key.mac) {
            (EncString::AesCbcHmac { iv, mac, data }, Some(mac_key)) => {
                let mut m = <HmacSha256 as Mac>::new_from_slice(mac_key).expect("any length");
                m.update(iv);
                m.update(data);
                // verify_slice compares in constant time.
                m.verify_slice(mac).map_err(|_| CryptoError::Mac)?;
                Aes256CbcDec::new(&key.enc.into(), &(*iv).into()).decrypt_padded_vec_mut::<Pkcs7>(data).map(Zeroizing::new).map_err(|_| CryptoError::Decrypt)
            }
            // The SDK only accepts the MAC-less type 0 with an AES-only key, so a type-2 key can't be
            // tricked into decrypting unauthenticated data.
            (EncString::AesCbc { iv, data }, None) => Aes256CbcDec::new(&key.enc.into(), &(*iv).into()).decrypt_padded_vec_mut::<Pkcs7>(data).map(Zeroizing::new).map_err(|_| CryptoError::Decrypt),
            _ => Err(CryptoError::WrongKey),
        }
    }

    pub fn decrypt_string(&self, key: &SymKey) -> Result<String> {
        let b = self.decrypt_bytes(key)?;
        String::from_utf8(b.to_vec()).map_err(|_| CryptoError::Decrypt)
    }

    pub fn decrypt_rsa(&self, private: &rsa::PrivateKey) -> Result<Zeroizing<Vec<u8>>> {
        let EncString::Rsa { typ, data } = self else { return Err(CryptoError::WrongKey) };
        let r = match typ {
            3 | 5 => private.decrypt(rsa::Oaep::<rsa::sha2::Sha256>::new(), data),
            _ => private.decrypt(rsa::Oaep::<sha1_oaep::Sha1>::new(), data),
        };
        r.map(Zeroizing::new).map_err(|_| CryptoError::Rsa)
    }
}

impl std::fmt::Display for EncString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncString::AesCbc { iv, data } => write!(f, "0.{}|{}", b64(iv), b64(data)),
            EncString::AesCbcHmac { iv, mac, data } => write!(f, "2.{}|{}|{}", b64(iv), b64(data), b64(mac)),
            EncString::Rsa { typ, data } => write!(f, "{typ}.{}", b64(data)),
        }
    }
}

/// Decrypts a cipher string to text.
pub fn dec(s: &str, key: &SymKey) -> Result<String> {
    EncString::parse(s)?.decrypt_string(key)
}

/// Decrypts a cipher string to bytes (keys, Send secrets).
pub fn dec_bytes(s: &str, key: &SymKey) -> Result<Zeroizing<Vec<u8>>> {
    EncString::parse(s)?.decrypt_bytes(key)
}

/// Encrypts text to a cipher string.
pub fn enc(s: &str, key: &SymKey) -> String {
    EncString::encrypt_str(s, key)
}

// ---------------------------------------------------------------------------------------- files

/// Encrypts a file (attachment, Send file): [2][iv 16][mac 32][data].
pub fn encrypt_buffer(plain: &[u8], key: &SymKey) -> Vec<u8> {
    let EncString::AesCbcHmac { iv, mac, data } = EncString::encrypt(plain, key) else { unreachable!() };
    let mut out = Vec::with_capacity(1 + 16 + 32 + data.len());
    out.push(2);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&mac);
    out.extend_from_slice(&data);
    out
}

pub fn decrypt_buffer(buf: &[u8], key: &SymKey) -> Result<Zeroizing<Vec<u8>>> {
    match buf.first() {
        Some(2) if buf.len() > 1 + 16 + 32 => {
            let iv: [u8; 16] = buf[1..17].try_into().expect("16");
            let mac: [u8; 32] = buf[17..49].try_into().expect("32");
            EncString::AesCbcHmac { iv, mac, data: buf[49..].to_vec() }.decrypt_bytes(key)
        }
        Some(0) if buf.len() > 1 + 16 => {
            let iv: [u8; 16] = buf[1..17].try_into().expect("16");
            EncString::AesCbc { iv, data: buf[17..].to_vec() }.decrypt_bytes(key)
        }
        Some(7) => Err(CryptoError::Unsupported),
        _ => Err(CryptoError::Parse),
    }
}

// ---------------------------------------------------------------------------------------- RSA

/// The account's RSA private key (PKCS#8 DER, decrypted with the user key).
pub fn private_key(der: &[u8]) -> Result<rsa::PrivateKey> {
    use rsa::pkcs8::DecodePrivateKey;
    rsa::PrivateKey::from_pkcs8_der(der).map_err(|_| CryptoError::Rsa)
}

// ---------------------------------------------------------------------------------------- Send

pub const SEND_PASSWORD_ITERATIONS: u32 = 100_000;

/// The password hash a Send is protected with: base64(PBKDF2-SHA256(password, Send secret, 100 000)).
pub fn send_password_hash(password: &str, secret: &[u8]) -> String {
    let mut h = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), secret, SEND_PASSWORD_ITERATIONS, &mut h[..]);
    b64(&h[..])
}

/// SHA-256 of a URI as base64 (the "uriChecksum" newer clients check).
pub fn uri_checksum(uri: &str) -> String {
    b64(&Sha256::digest(uri.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from the Bitwarden SDK (bitwarden-crypto tests).
    #[test]
    fn pbkdf2_password_hash() {
        let kdf = Kdf::Pbkdf2 { iterations: 100_000 };
        for salt in ["test@bitwarden.com", "TEST@bitwarden.com", " test@bitwarden.com"] {
            let mk = master_key("asdfasdf", salt, &kdf).unwrap();
            assert_eq!(master_password_hash(&mk, "asdfasdf", 1), "wmyadRMyBZOH7P/a/ucTCbSghKgdzDpPqUnu/DAVtSw=");
        }
    }

    #[test]
    fn argon2_password_hash() {
        let kdf = Kdf::Argon2id { iterations: 4, memory: 32, parallelism: 2 };
        // The SDK derives with the salt as given here (not an e-mail), so call the KDF directly.
        let mk = kdf.derive(b"asdfasdf", b"test_salt").unwrap();
        assert_eq!(master_password_hash(&mk, "asdfasdf", 1), "PR6UjYmjmppTYcdyTiNbAhPJuQQOmynKbdEl1oyi/iQ=");
    }

    #[test]
    fn stretch_matches_sdk() {
        let key: [u8; 32] = [31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81, 138, 167, 69, 167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75];
        let s = SymKey::stretch(&key);
        assert_eq!(s.enc, [111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23, 142, 134, 120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96]);
        assert_eq!(s.mac.unwrap(), [221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16, 48, 61, 127, 166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155]);
    }

    #[test]
    fn parse_and_print() {
        let s = "2.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==|Q6PkuT+KX/axrgN9ubD5Ajk2YNwxQkgs3WJM0S0wtG8=";
        assert_eq!(EncString::parse(s).unwrap().to_string(), s);
        let s0 = "0.pMS6/icTQABtulw52pq2lg==|XXbxKxDTh+mWiN1HjH2N1w==";
        assert_eq!(EncString::parse(s0).unwrap().to_string(), s0);
        for bad in ["2.AAECAw==|Y3Q=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", "2.AAECAwQFBgcICQoLDA0ODw==|Y3Q=|AAECAw==", "0.AAECAw==|Y3Q=", "2.!!!!|Y3Q=|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="] {
            assert!(EncString::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(EncString::parse("7.abc"), Err(CryptoError::Unsupported));
    }

    #[test]
    fn roundtrip_and_tamper() {
        let k = SymKey::generate();
        let e = enc("hunter2 ✓", &k);
        assert_eq!(dec(&e, &k).unwrap(), "hunter2 ✓");
        // Flip a bit of the data: the MAC must catch it.
        let EncString::AesCbcHmac { iv, mac, mut data } = EncString::parse(&e).unwrap() else { panic!() };
        data[0] ^= 1;
        assert_eq!(EncString::AesCbcHmac { iv, mac, data }.decrypt_string(&k), Err(CryptoError::Mac));
        // Another key fails too.
        assert_eq!(dec(&e, &SymKey::generate()), Err(CryptoError::Mac));
        // A type-0 string is refused with a key that has a MAC part.
        let EncString::AesCbcHmac { iv, data, .. } = EncString::parse(&e).unwrap() else { panic!() };
        assert_eq!(EncString::AesCbc { iv, data }.decrypt_string(&k), Err(CryptoError::WrongKey));
    }

    #[test]
    fn user_key_roundtrip() {
        let mk = master_key("correct horse", "Alex@Example.org", &Kdf::Pbkdf2 { iterations: 5000 }).unwrap();
        let uk = SymKey::generate();
        let p = protect_user_key(&mk, &uk);
        let back = decrypt_user_key(&mk, &p).unwrap();
        assert_eq!(back.enc, uk.enc);
        assert_eq!(back.mac, uk.mac);
        let other = master_key("correct horse", "alex@example.org ", &Kdf::Pbkdf2 { iterations: 5000 }).unwrap();
        assert_eq!(*other, *mk, "the e-mail is trimmed and lower-cased");
    }

    #[test]
    fn buffers() {
        let k = SymKey::generate();
        let b = encrypt_buffer(b"file contents", &k);
        assert_eq!(b[0], 2);
        assert_eq!(&decrypt_buffer(&b, &k).unwrap()[..], b"file contents");
        let mut t = b.clone();
        *t.last_mut().unwrap() ^= 1;
        assert!(decrypt_buffer(&t, &k).is_err());
    }

    #[test]
    fn kdf_limits() {
        assert!(Kdf::Pbkdf2 { iterations: 1000 }.check().is_err());
        assert!(Kdf::Pbkdf2 { iterations: 100_000 }.is_weak() && !Kdf::Pbkdf2 { iterations: 600_000 }.is_weak());
        assert!(!Kdf::Argon2id { iterations: 3, memory: 64, parallelism: 4 }.is_weak());
        assert!(Kdf::Pbkdf2 { iterations: 600_000 }.strength() > Kdf::Pbkdf2 { iterations: 100_000 }.strength());
        assert!(Kdf::Argon2id { iterations: 2, memory: 16, parallelism: 1 }.strength() > Kdf::Pbkdf2 { iterations: 2_000_000 }.strength());
        assert!(Kdf::Argon2id { iterations: 1, memory: 64, parallelism: 4 }.check().is_err());
        assert!(Kdf::Argon2id { iterations: 3, memory: 4096, parallelism: 4 }.check().is_err());
        assert!(Kdf::Argon2id { iterations: 3, memory: 64, parallelism: 4 }.check().is_ok());
    }

    #[test]
    fn shareable_key_is_deterministic() {
        let a = SymKey::shareable(&[7u8; 16], "send", Some("send"));
        let b = SymKey::shareable(&[7u8; 16], "send", Some("send"));
        assert_eq!(a.enc, b.enc);
        assert_ne!(a.enc, SymKey::shareable(&[8u8; 16], "send", Some("send")).enc);
    }

    /// A private key (PKCS#8) and two wrapped organisation keys written with the RSA library of
    /// VaultCtrl 1.0.5 (rsa 0.9): they still open after the library update, with SHA-1 (type 4, what
    /// Bitwarden uses) and SHA-256 (type 3).
    #[test]
    fn rsa_oaep_written_by_the_released_version() {
        const DER: &str = "MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQD8YkzzhuJAWoFqvx4Gi4NA7XjAPMKV6NJKvQf6qK1s35aeu8jIOrqttPB8MrhnhbGVqiCcBGhXGI8tsozAm1wIWPbEwTzPy+C9K/TuIUkmegwwaJfB3/+mjsxx/poW3LFovps7BNbwutxu0wCrZN1fdD/84jlJcuVsQFu7DDddoRliRSDrlaStn6gzAnwdh30xW+QvQ8apKUembnMYDsilezobXrK29ylapF5js9nUpQlZmZavN1VG73zxFSeWgzcN8Hj0YWA4c0NE0ive0SPZ2DhS9efSp33gGVbnXFUv3I++o9RqKqM0CO1VKlBn1ZYRMe1Rm7NzcHgd7++gjHpjAgMBAAECggEBAPXHjQTDYGYnPU0FHWpmRsXd/O/Iu/5dIx2hhLm3tlwGSZn/aYKEnvM299MbWbWG3u/PI76MFEhtJFHuRV/0a+W9LWNig6Qg+ZV/zyBvzdrolCI4WUF2sHI1Mif5N3n4JdTJekY5alA4yR4r4cUHjwW8IexVKlC60W1gJ3S6atiDcS2qlCrXuuj21u/Qz6t5hwDmxn6NG6YBDSPyqUrJrjlKoM3gZNDFaTnboLOnE8f+chjOw3aK909KJMcTGtxR/xEA8L/9qXskD8nwAvp17QZ0Xd2UlkF3pwWGej4pC+pUEg0Xf+1Ic+OBEiaQ+O3OVLBZA5RWgB5VDGUKBFxLG4ECgYEA/MvP6CFLgsaoa+1sOZZYmzT9wuD5CVt9w6lITFc4WW/cp7VUrRg6um6cOO3FYorsGhpb1BTsLEWEcjuKWybKRqoXkLP6RMy3UYeeS6lZCqNxAxLWdrK9hoXtYor8D9cQ8TnFs2URNzEOuYKIm6tdMQw3R+J147qiLCV2lHlJPiECgYEA/5Umt1YiixaF5YguYYqKKKDqCqla1NgsIfnsw0dgPNVdQwgmM5lqlvTOB8wLPHrqEBXZxunZYVx7SWgacDbXPeO7HxKDc7orjhPw0EprdyTsy1UE5Y9utZ7mnl37vjSbVuQiazkhaE407VklMZekkD+8VlQpCuYu8lhQoRMYwAMCgYAuIyCB1DnM12b7s6xR4k+vm/9IZvjsrUcJw8aPMEf3gsP5081tfgOR7QgUF8kzj/lBVlg2H89u0Q04MAezVSQLu5Vrcn2VuusmNSM92d2HZIcGsZR0u3B9scm+d3FDjtPnwsyDTknTEeAHGXzHNIJgpkMcmoc7ld9tQTUgKfalIQKBgQDCiOlmJLa4PVV/Jw9+iO+uCwT5Rnxvg3bcCZov7PUQeKq66coB/mUGL6Feh+2JhFkCE0+muroOBFGGxylQfj2IyvzTosjRXkPmqcDjGbIAhueBwN2wSWNP9Hm+0vRZizstgQm9qUeHV/erLO5FeBH3Bbw5zWdL93aGWbhNUfbFtwKBgQDbT+RlOhcM1sGL/S4DbyyMGSSo2MCN74LeXLgLaQGnWH7ohOCUWDceUD53pXKXOcymS4ISrD6y8POh+Nx8ojagBoMjQ/2Vf03EliFl4FqimsHJUVoVYAt0O0xhN0KNwEo/WmpTgGoGKAYDmKUjVcCjOa0x66waaCAb7m4GRvY0kA==";
        const SHA1: &str = "AU0EXxg22/vH7Jqg2Wya8O6K3hLUJ5gAceJDgURLRMeJZjJ+6NnAq06BojOwW1rggQfM2chTHu4tFKBMjcpQjDv9Z7YA7kldFONFKQEPQ1gAEX2zcypqdepMlmZoKdHAko3CPB3GLdrXLsvo7S7cpraXOTye5BMDfbmTulsQFn6Tp0G5WCquZSFHR8hoTtrra3M+BnUd9jMBTmIuAHeOPm0kRZvsDtAMBzeGPkO+sviZmbzfA6G7Ww2g5Pmou/+T/X0akCGiymJxl3YNKjMcMzUA+uJKVoZr09khUbQ9TgFtLapr2mVVgtBCiPTyfK7udAUdfYz97WQBtuztJlv79w==";
        const SHA256: &str = "ujAUKyKRv2W8aVTlWSbaoopcREmyyCm3u+wyNGz79Rmhy8HLbOv9bLnA3q2BMWMYFQdQ/pU4aOVDJIgFL+AJC1zT7Rzr6+/X/PlFdMs0X7rNXgZuY1VfaFzIbvGSGp88oOWQmGauRLinEOwumIj1j3rrgLI/TR4nkjh8rS8e5PTkziYJ4q2YX36jpknHIc3MY+hcOS2t+JOimcDetMqEQRpMtcTQC9rtah91BedLW0sCL/lsPu6ICt2un+wu+gurZEnRmGBxMynjFB0jHBHvUvRBUYfEkyFnVJZYA9AUe/k4ammK38C4SF9cTqmYAAV3iJkihRk8vWYkT9Lb2yZPGw==";
        let key = private_key(&unb64(DER).unwrap()).unwrap();
        for (typ, ct) in [(4, SHA1), (3, SHA256)] {
            let es = EncString::parse(&format!("{typ}.{ct}")).unwrap();
            assert_eq!(es.decrypt_rsa(&key).unwrap().as_slice(), &[0x5au8; 64][..]);
        }
        // The wrong padding hash is refused, not misread.
        assert!(EncString::parse(&format!("3.{SHA1}")).unwrap().decrypt_rsa(&key).is_err());
        // A damaged key file is an error.
        assert!(private_key(&unb64(DER).unwrap()[..100]).is_err());
    }
}

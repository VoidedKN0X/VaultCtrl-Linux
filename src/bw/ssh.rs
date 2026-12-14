// SPDX-License-Identifier: GPL-3.0-only
//! SSH keys for the SSH key item type: a new Ed25519 key in the OpenSSH format (as Bitwarden
//! generates), and the public key and SHA-256 fingerprint read from any OpenSSH private key (the
//! public part sits unencrypted in the file's header, for every key type).

use base64::Engine;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const MAGIC: &[u8] = b"openssh-key-v1\0";

fn put_str(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn get_str<'a>(b: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(b.get(*pos..*pos + 4)?.try_into().ok()?) as usize;
    let s = b.get(*pos + 4..*pos + 4 + n)?;
    *pos += 4 + n;
    Some(s)
}

/// The public key line ("ssh-ed25519 AAAA…") and fingerprint ("SHA256:…") of a public key blob.
fn describe(blob: &[u8]) -> Option<(String, String)> {
    let mut p = 0;
    let kind = std::str::from_utf8(get_str(blob, &mut p)?).ok()?.to_string();
    let b64 = base64::engine::general_purpose::STANDARD;
    let fp = format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(blob)));
    Some((format!("{kind} {}", b64.encode(blob)), fp))
}

/// A new Ed25519 key: (private key in OpenSSH PEM, public key line, fingerprint).
pub fn generate_ed25519() -> (Zeroizing<String>, String, String) {
    let sk = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let pk = sk.verifying_key().to_bytes();
    let mut blob = Vec::new();
    put_str(&mut blob, b"ssh-ed25519");
    put_str(&mut blob, &pk);
    let check: [u8; 4] = super::crypto::random_bytes();
    let mut private = Zeroizing::new(Vec::new());
    private.extend_from_slice(&check);
    private.extend_from_slice(&check);
    put_str(&mut private, b"ssh-ed25519");
    put_str(&mut private, &pk);
    let mut both = Zeroizing::new(sk.to_bytes().to_vec());
    both.extend_from_slice(&pk);
    put_str(&mut private, &both);
    put_str(&mut private, b"");
    let mut i = 1u8;
    while private.len() % 8 != 0 {
        private.push(i);
        i += 1;
    }
    let mut file = Zeroizing::new(MAGIC.to_vec());
    put_str(&mut file, b"none");
    put_str(&mut file, b"none");
    put_str(&mut file, b"");
    file.extend_from_slice(&1u32.to_be_bytes());
    put_str(&mut file, &blob);
    put_str(&mut file, &private);
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&file[..]));
    let mut pem = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    let (public, fp) = describe(&blob).unwrap_or_default();
    (pem, public, fp)
}

/// The public key line and fingerprint of an OpenSSH private key (encrypted or not).
pub fn public_of(private_pem: &str) -> Option<(String, String)> {
    let body: String = private_pem.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
    let bytes = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(body).ok()?);
    if !bytes.starts_with(MAGIC) {
        return None;
    }
    let mut p = MAGIC.len();
    get_str(&bytes, &mut p)?; // cipher
    get_str(&bytes, &mut p)?; // kdf
    get_str(&bytes, &mut p)?; // kdf options
    let n = u32::from_be_bytes(bytes.get(p..p + 4)?.try_into().ok()?);
    p += 4;
    if n < 1 {
        return None;
    }
    describe(get_str(&bytes, &mut p)?)
}

/// The fingerprint of a public key line ("ssh-ed25519 AAAA… comment").
pub fn fingerprint_of_public(line: &str) -> Option<String> {
    let b = line.split_whitespace().nth(1)?;
    let blob = base64::engine::general_purpose::STANDARD.decode(b).ok()?;
    describe(&blob).map(|d| d.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_reads_back() {
        let (pem, public, fp) = generate_ed25519();
        assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(public.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(public_of(&pem), Some((public.clone(), fp.clone())));
        assert_eq!(fingerprint_of_public(&format!("{public} alex@phone")), Some(fp));
    }
}

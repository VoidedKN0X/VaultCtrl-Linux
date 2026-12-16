// SPDX-License-Identifier: GPL-3.0-only
//! The settings: a JSON file in ~/.config/vaultctrl (vaultctrl-test for test instances). No secrets
//! here: those are sealed by data/store.rs.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use vaultcore::bw::generator;

#[derive(Clone, Serialize, Deserialize, PartialEq, Debug)]
#[serde(default)]
pub struct Prefs {
    // Appearance
    /// "system", "light", "dark" or "black".
    pub theme: String,
    /// "Colour from wallpaper": the phone's accent colour instead of VaultCtrl's blue (on by default).
    pub system_accent: bool,
    pub reduce_transparency: bool,
    // Security
    /// Seconds away before the vault locks: 0 as soon as you leave, -1 only when VaultCtrl restarts,
    /// -2 never (the key is kept sealed in the keyring).
    pub vault_timeout: i64,
    /// "lock" or "logout" when the timeout runs out.
    pub timeout_action: String,
    /// Lock when the phone locks (Phosh's lock screen).
    pub lock_with_phone: bool,
    /// With a PIN: ask for the master password after VaultCtrl restarts (the PIN key only in memory).
    pub pin_needs_password_on_restart: bool,
    /// Seconds before copied secrets are cleared from the clipboard (0: never).
    pub clipboard_clear: u32,
    // Vault
    pub show_icons: bool,
    /// Show verification codes in the item list.
    pub show_totp_in_list: bool,
    /// After copying a password, put the verification code on the clipboard next.
    pub copy_totp_after_password: bool,
    /// Default URI match: None is "base domain".
    pub default_match: Option<u8>,
    pub sync_on_unlock: bool,
    // Generator
    pub generator: generator::Options,
    // Remembered for the login screen
    pub last_region: String,
    pub last_server: String,
    pub last_email: String,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            theme: "system".into(),
            system_accent: true,
            reduce_transparency: false,
            vault_timeout: 15 * 60,
            timeout_action: "lock".into(),
            lock_with_phone: true,
            pin_needs_password_on_restart: true,
            clipboard_clear: 30,
            show_icons: false,
            show_totp_in_list: true,
            copy_totp_after_password: false,
            default_match: None,
            sync_on_unlock: true,
            generator: generator::Options::default(),
            last_region: "us".into(),
            last_server: String::new(),
            last_email: String::new(),
        }
    }
}

pub fn dir() -> PathBuf {
    gtk::glib::user_config_dir().join(if crate::test_mode() { "vaultctrl-test" } else { "vaultctrl" })
}

/// Where the sealed account, tokens and offline vault live (~/.local/share/vaultctrl).
pub fn data_dir() -> PathBuf {
    gtk::glib::user_data_dir().join(if crate::test_mode() { "vaultctrl-test" } else { "vaultctrl" })
}

fn path() -> PathBuf {
    dir().join("settings.json")
}

pub fn load() -> Prefs {
    std::fs::read(path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn save(p: &Prefs) {
    let path = path();
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    if let Ok(j) = serde_json::to_vec_pretty(p) {
        crate::data::store::write_private(&path, &j);
    }
}

pub fn update(f: impl FnOnce(&mut Prefs)) -> Prefs {
    let mut p = load();
    f(&mut p);
    save(&p);
    p
}

/// Settings backup: the settings as JSON, without the remembered e-mail and server.
pub fn export() -> String {
    let mut p = load();
    p.last_email.clear();
    p.last_server.clear();
    serde_json::to_string_pretty(&serde_json::json!({ "app": "VaultCtrl", "version": 1, "settings": p })).unwrap_or_default()
}

/// Restores a settings backup; returns the settings now in use.
pub fn import(json: &str) -> anyhow::Result<Prefs> {
    let v: serde_json::Value = serde_json::from_str(json)?;
    if v.get("app").and_then(|a| a.as_str()) != Some("VaultCtrl") {
        anyhow::bail!("{}", crate::i18n::t("This isn't a VaultCtrl settings backup."));
    }
    let mut p: Prefs = serde_json::from_value(v.get("settings").cloned().unwrap_or_default())?;
    let cur = load();
    p.last_email = cur.last_email;
    p.last_server = cur.last_server;
    p.last_region = cur.last_region;
    save(&p);
    Ok(p)
}

// ---------- The strongest password protection each account has shown ----------

fn kdf_path() -> PathBuf {
    data_dir().join("kdf-seen.json")
}

fn kdf_key(base: &str, email: &str) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(format!("{}|{}", base.trim().trim_end_matches('/').to_lowercase(), email.trim().to_lowercase()).as_bytes());
    d[..12].iter().map(|b| format!("{b:02x}")).collect()
}

fn kdf_seen() -> std::collections::BTreeMap<String, u64> {
    std::fs::read(kdf_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// The strongest key-stretching setting ([vaultcore::bw::crypto::Kdf::strength]) the server has
/// given for this account on this phone, if any. A server that later asks for less is refused
/// before the master password's hash is sent: a hacked server could ask for few rounds to crack it.
pub fn kdf_floor(base: &str, email: &str) -> Option<u64> {
    kdf_seen().get(&kdf_key(base, email)).copied()
}

/// Remembers `strength` for this account when it is the strongest so far.
pub fn kdf_remember(base: &str, email: &str, strength: u64) {
    let mut m = kdf_seen();
    let k = kdf_key(base, email);
    if m.get(&k).is_none_or(|old| *old < strength) {
        m.insert(k, strength);
        let _ = std::fs::create_dir_all(data_dir());
        if let Ok(j) = serde_json::to_vec(&m) {
            crate::data::store::write_private(&kdf_path(), &j);
        }
    }
}

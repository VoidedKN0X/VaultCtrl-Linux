// SPDX-License-Identifier: GPL-3.0-only
//! The settings: a JSON file in ~/.config/vaultctrl (vaultctrl-test for test instances). No secrets
//! here: those are sealed by data/store.rs.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use vaultcore::bw::generator;

use crate::intact;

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

pub fn path() -> PathBuf {
    dir().join("settings.json")
}

pub fn load() -> Prefs {
    let (mut p, state) = intact::load_checked::<Prefs>(&path());
    if state.suspect() {
        // Nobody knows how strict it was: as strict as it gets, and the window says that you should look.
        p.vault_timeout = 0;
        p.lock_with_phone = true;
        p.pin_needs_password_on_restart = true;
        save(&p);
    }
    p
}

pub fn save(p: &Prefs) {
    if !serde_json::to_vec_pretty(p).is_ok_and(|j| intact::write(&path(), &j).is_ok()) {
        crate::data::store::not_saved();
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

/// Reads a settings backup, without using it yet.
pub fn read_backup(json: &str) -> anyhow::Result<serde_json::Value> {
    let bad = || anyhow::anyhow!("{}", crate::i18n::t("This isn't a VaultCtrl settings backup."));
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| bad())?;
    if v.get("app").and_then(|a| a.as_str()) != Some("VaultCtrl") {
        return Err(bad());
    }
    if v.get("version").and_then(|n| n.as_i64()).unwrap_or(1) > 1 {
        anyhow::bail!("{}", crate::i18n::t("This file is from a newer VaultCtrl. Update the app first."));
    }
    let s = v.get("settings").filter(|s| s.is_object()).cloned().unwrap_or_else(|| serde_json::json!({}));
    serde_json::from_value::<Prefs>(s.clone()).map_err(|_| bad())?;
    Ok(s)
}

/// Longer is looser; "only when VaultCtrl restarts" and then "never" are the loosest.
fn loose(timeout: i64) -> i64 {
    match timeout {
        -1 => i64::MAX - 1,
        -2 => i64::MAX,
        t => t,
    }
}

/// Whether vault timeout `new` locks later than `cur` (then the master password is asked first).
pub fn looser_timeout(new: i64, cur: i64) -> bool {
    loose(new) > loose(cur)
}

/// A backup's settings on top of the current ones, as on Android: vault, generator and look are replaced;
/// security only gets stricter, never looser. The remembered server and e-mail stay as they are.
fn merge(file: &serde_json::Value, cur: &Prefs) -> Prefs {
    // A field the file doesn't have keeps its current value.
    let mut all = serde_json::to_value(cur).unwrap_or_default();
    if let (Some(all), Some(file)) = (all.as_object_mut(), file.as_object()) {
        for (k, v) in file {
            all.insert(k.clone(), v.clone());
        }
    }
    let n: Prefs = serde_json::from_value(all).unwrap_or_else(|_| cur.clone());
    let clip = |c: u32| if c == 0 { u32::MAX } else { c };
    Prefs {
        theme: if ["system", "light", "dark", "black"].contains(&n.theme.as_str()) { n.theme } else { cur.theme.clone() },
        vault_timeout: if n.vault_timeout >= -2 && looser_timeout(cur.vault_timeout, n.vault_timeout) { n.vault_timeout } else { cur.vault_timeout },
        timeout_action: if n.timeout_action == "logout" { n.timeout_action } else { cur.timeout_action.clone() },
        lock_with_phone: cur.lock_with_phone || n.lock_with_phone,
        pin_needs_password_on_restart: cur.pin_needs_password_on_restart || n.pin_needs_password_on_restart,
        clipboard_clear: if clip(n.clipboard_clear) < clip(cur.clipboard_clear) { n.clipboard_clear } else { cur.clipboard_clear },
        show_icons: cur.show_icons && n.show_icons,
        default_match: if n.default_match.is_none_or(|m| m <= 5) { n.default_match } else { cur.default_match },
        last_email: cur.last_email.clone(),
        last_server: cur.last_server.clone(),
        last_region: cur.last_region.clone(),
        ..n
    }
}

/// Uses a backup read with [`read_backup`]; returns the settings now in use.
pub fn restore(file: &serde_json::Value) -> Prefs {
    let p = merge(file, &load());
    save(&p);
    p
}

// ---------- The strongest password protection each account has shown ----------

pub fn kdf_path() -> PathBuf {
    data_dir().join("kdf-seen.json")
}

fn kdf_key(base: &str, email: &str) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(format!("{}|{}", base.trim().trim_end_matches('/').to_lowercase(), email.trim().to_lowercase()).as_bytes());
    d[..12].iter().map(|b| format!("{b:02x}")).collect()
}

fn kdf_seen() -> std::collections::BTreeMap<String, u64> {
    intact::load(&kdf_path())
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
        if let Ok(j) = serde_json::to_vec(&m) {
            let _ = intact::write(&kdf_path(), &j);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_only_makes_security_stricter() {
        let cur = Prefs { vault_timeout: 60, clipboard_clear: 30, timeout_action: "logout".into(), last_email: "alex@example.com".into(), ..Prefs::default() };
        let loose = serde_json::json!({"vault_timeout": -2, "clipboard_clear": 0, "timeout_action": "lock", "lock_with_phone": false, "pin_needs_password_on_restart": false, "show_icons": true, "theme": "black", "last_email": "eve@example.com"});
        let p = merge(&loose, &cur);
        assert_eq!(p, Prefs { theme: "black".into(), ..cur.clone() });
        let strict = serde_json::json!({"vault_timeout": 0, "clipboard_clear": 10});
        let p = merge(&strict, &cur);
        assert_eq!((p.vault_timeout, p.clipboard_clear), (0, 10));
        let never = Prefs { vault_timeout: -2, clipboard_clear: 0, ..Prefs::default() };
        let p = merge(&serde_json::json!({"vault_timeout": -1, "clipboard_clear": 300}), &never);
        assert_eq!((p.vault_timeout, p.clipboard_clear), (-1, 300));
        // Fields the file doesn't have, and odd values, change nothing.
        assert_eq!(merge(&serde_json::json!({"theme": "pink", "vault_timeout": -9}), &cur), cur);
    }

    #[test]
    fn a_later_lock_is_looser() {
        for (new, cur, looser) in [(300, 60, true), (60, 300, false), (60, 60, false), (0, 60, false), (-1, 4 * 3600, true), (-2, -1, true), (-1, -2, false), (900, -1, false), (0, -2, false)] {
            assert_eq!(looser_timeout(new, cur), looser, "{cur} to {new}");
        }
    }

    #[test]
    fn only_our_own_files() {
        assert!(read_backup("no json").is_err());
        assert!(read_backup(r#"{"app": "OtherCtrl", "settings": {}}"#).is_err());
        assert!(read_backup(r#"{"app": "VaultCtrl", "version": 2, "settings": {}}"#).is_err());
        assert!(read_backup(r#"{"app": "VaultCtrl", "version": 1, "settings": {"theme": 3}}"#).is_err());
        assert!(read_backup(r#"{"app": "VaultCtrl", "version": 1, "settings": {"hide_recents": true}}"#).is_ok());
    }
}

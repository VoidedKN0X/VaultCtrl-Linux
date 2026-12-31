// SPDX-License-Identifier: GPL-3.0-only
//! One signed-in account: logging in (master password, two-step login, new-device codes, API key),
//! locking and unlocking (master password, a key from the PIN or the fingerprint), syncing, and
//! every change to the vault (items, folders, collections, attachments, Sends), each encrypted on
//! the phone before it's sent.
//!
//! What has to survive a restart goes through [`Store`]: the account (its keys are still encrypted
//! with the master key), the tokens and the last sync (still encrypted with the vault's keys). The
//! app seals all three again with a key from the keyring before writing them.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Context, anyhow, bail};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::api::{self, Api, Login, LoginOk, Tokens, Unsure, Urls, field, field_str};
use super::crypto::{self, EncString, Kdf, SymKey};
use super::model::{self, Item, Keys, Vault};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Account {
    /// "us", "eu" or "self".
    pub region: String,
    pub base: String,
    pub urls: Urls,
    pub email: String,
    pub name: String,
    pub user_id: String,
    pub kdf: Option<Kdf>,
    /// The master password salt when the server keeps one apart from the e-mail.
    pub salt: Option<String>,
    /// The user key, encrypted with the stretched master key.
    pub protected_key: String,
    /// The RSA private key, encrypted with the user key.
    pub private_key: Option<String>,
    pub device_id: String,
    pub premium: bool,
    /// Unix seconds of the last successful sync.
    pub last_sync: i64,
    /// Since then the server didn't take this login, or had another account's vault: it may have been set up anew, and
    /// what is on the phone may be the last copy.
    pub refused: bool,
}

impl Account {
    pub fn salt(&self) -> String {
        self.salt.clone().unwrap_or_else(|| self.email.trim().to_lowercase())
    }
    pub fn kdf(&self) -> Kdf {
        self.kdf.unwrap_or(Kdf::Pbkdf2 { iterations: 600_000 })
    }
}

/// Where the account, the tokens and the cache are kept (sealed by the app).
pub trait Store: Send + Sync {
    fn save_account(&self, a: &Account);
    fn save_tokens(&self, t: &Tokens);
    /// False: it isn't on the disk.
    fn save_cache(&self, v: &Value) -> bool;
    /// There is a saved vault, readable or not.
    fn has_cache(&self) -> bool;
    fn load_copy(&self) -> SavedCopy;
    /// False: it isn't on the disk.
    fn save_copy(&self, c: &VaultCopy) -> bool;
    /// False: it's still there.
    fn drop_copy(&self) -> bool;
}

/// The vault as it was before the server said that it is empty, with the account's keys of then: a server that was set
/// up anew, or a new master password, brings other ones, and this copy must still open with its own.
#[derive(Clone, Serialize, Deserialize)]
pub struct VaultCopy {
    pub account: Account,
    pub vault: Value,
}

pub enum SavedCopy {
    None,
    Here(Box<VaultCopy>),
    /// It's there and can't be opened now.
    Shut,
}

fn rows<'a>(v: &'a Value, list: &str) -> &'a [Value] {
    field(v, list).and_then(|l| l.as_array()).map_or(&[], |l| l.as_slice())
}

/// Everything of `copy` is on the server again: each item by its id, in the trash only if it was there already, not older
/// than the copy's, and with as many attachments. A date that can't be read counts as older.
fn all_back(copy: &Value, now: &Value) -> bool {
    let there: HashMap<String, &Value> = rows(now, "ciphers").iter().filter_map(|c| Some((field_str(c, "id")?, c))).collect();
    let date = |c: &Value| field_str(c, "revisionDate").and_then(|d| api::parse_iso(&d));
    rows(copy, "ciphers").iter().all(|old| {
        let Some(new) = field_str(old, "id").and_then(|i| there.get(&i).copied()) else { return false };
        let (Some(was), Some(is)) = (date(old), date(new)) else { return false };
        is >= was && (field_str(new, "deletedDate").is_none() || field_str(old, "deletedDate").is_some()) && rows(new, "attachments").len() >= rows(old, "attachments").len()
    })
}

/// Waiting between the master password and the server's yes: what the next try needs.
pub struct Pending {
    pub api: Arc<Api>,
    pub region: String,
    pub base: String,
    pub email: String,
    pub kdf: Kdf,
    pub salt: Option<String>,
    pub master_key: Zeroizing<[u8; 32]>,
    pub hash: Zeroizing<String>,
}

impl Pending {
    /// Asks the server for the account's KDF, then derives the master key (slow: Tokio's blocking pool).
    pub async fn start(region: &str, base: &str, device_id: &str, device_name: &str, email: &str, password: Zeroizing<String>) -> anyhow::Result<Pending> {
        let urls = Urls::new(region, base)?;
        let api = Arc::new(Api::new(urls, device_id, device_name));
        let (kdf, salt) = api.prelogin(email).await?;
        kdf.check().map_err(|e| anyhow!("{e}"))?;
        let s = salt.clone().unwrap_or_else(|| email.trim().to_lowercase());
        let (mk, hash) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let mk = kdf.derive(password.as_bytes(), s.as_bytes()).map_err(|e| anyhow!("{e}"))?;
            let hash = Zeroizing::new(crypto::master_password_hash(&mk, &password, 1));
            Ok((mk, hash))
        })
        .await??;
        Ok(Pending { api, region: region.into(), base: base.into(), email: email.trim().into(), kdf, salt, master_key: mk, hash })
    }

    pub async fn login(&self, two_factor: Option<(i32, String, bool)>, new_device_otp: Option<String>) -> anyhow::Result<Login> {
        self.api.login_password(&self.email, &self.hash, two_factor, new_device_otp).await
    }

    pub async fn send_email_code(&self) -> anyhow::Result<()> {
        self.api.send_email_code(&self.email, &self.hash).await
    }

    pub async fn resend_new_device_code(&self) -> anyhow::Result<()> {
        self.api.resend_new_device_code(&self.email, &self.hash).await
    }
}

pub struct Session {
    pub api: Arc<Api>,
    account: Mutex<Account>,
    keys: RwLock<Option<Arc<Keys>>>,
    raw: Mutex<Value>,
    store: Arc<dyn Store>,
    /// New folders have no page of their own: one draft for all, told apart by the folder's name.
    folders: Draft,
    key_changed: AtomicBool,
    /// How often the account's key changed: what was encrypted before that isn't sent any more ([Self::same_key]).
    changes: AtomicU32,
}

/// What one editor page is making. When a save got no answer, it keeps the encrypted names that were sent,
/// so that saving the same page again changes what was made instead of making a second. Another page, also
/// with the very same name and user name, has its own: it never touches this one.
#[derive(Default)]
pub struct Draft(Mutex<Vec<String>>);

impl Draft {
    fn add(&self, enc_name: &str) {
        if let Ok(mut n) = self.0.lock() {
            n.push(enc_name.to_string());
        }
    }
    fn forget(&self) {
        if let Ok(mut n) = self.0.lock() {
            n.clear();
        }
    }
    fn names(&self) -> Vec<String> {
        self.0.lock().map(|n| n.clone()).unwrap_or_default()
    }
}

/// A success that doesn't bring back what was asked for doesn't say what happened.
fn answered(r: anyhow::Result<Value>, ok: impl Fn(&Value) -> bool) -> anyhow::Result<Value> {
    r.and_then(|v| if ok(&v) { Ok(v) } else { Err(Unsure.into()) })
}

/// The entry in a list ("ciphers", "folders", "sends") that a test accepts.
fn entry(raw: &Value, list: &str, f: impl Fn(&Value) -> bool) -> Option<Value> {
    field(raw, list)?.as_array()?.iter().find(|c| f(c)).cloned()
}

/// Every save encrypts the name anew, so the encrypted name says which save an entry came from.
fn named(raw: &Value, list: &str, enc_name: &str) -> Option<Value> {
    entry(raw, list, |c| field_str(c, "name").as_deref() == Some(enc_name))
}

fn by_id(raw: &Value, list: &str, id: &str) -> Option<Value> {
    entry(raw, list, |c| field_str(c, "id").as_deref() == Some(id))
}

/// `private` was encrypted with another key than `user`: only when it is whole and its seal doesn't fit. An answer that
/// can't be read says nothing, and must not lock anybody out.
fn another_key(private: &str, user: &SymKey) -> bool {
    EncString::parse(private).is_ok_and(|e| matches!(e.decrypt_bytes(user), Err(crypto::CryptoError::Mac)))
}

fn decrypt_org_keys(raw: &Value, user: &SymKey, private_key: Option<&str>) -> HashMap<String, SymKey> {
    let mut orgs = HashMap::new();
    let Some(pk) = private_key.and_then(|p| crypto::dec_bytes(p, user).ok()).and_then(|der| crypto::private_key(&der).ok()) else { return orgs };
    let profile = field(raw, "profile").cloned().unwrap_or(Value::Null);
    if let Some(list) = field(&profile, "organizations").and_then(|o| o.as_array()) {
        for o in list {
            let (Some(id), Some(k)) = (field_str(o, "id"), field_str(o, "key")) else { continue };
            if let Some(key) = EncString::parse(&k).ok().and_then(|e| e.decrypt_rsa(&pk).ok()).and_then(|b| SymKey::from_bytes(&b).ok()) {
                orgs.insert(id, key);
            }
        }
    }
    orgs
}

impl Session {
    /// A session for a saved account (locked until one of the unlock methods succeeds).
    pub fn resume(account: Account, tokens: Tokens, cache: Value, store: Arc<dyn Store>, device_name: &str) -> Session {
        let api = Arc::new(Api::new(account.urls.clone(), &account.device_id, device_name));
        api.set_tokens(tokens);
        let s2 = store.clone();
        api.on_tokens(move |t| s2.save_tokens(t));
        Session { api, account: Mutex::new(account), keys: RwLock::new(None), raw: Mutex::new(cache), store, folders: Draft::default(), key_changed: AtomicBool::new(false), changes: AtomicU32::new(0) }
    }

    /// Finishes a password login: decrypts the user key with the master key and keeps the account.
    pub fn from_login(p: &Pending, ok: LoginOk, store: Arc<dyn Store>) -> anyhow::Result<Session> {
        let protected = ok.key.clone().ok_or_else(|| anyhow!("the server sent no account key (is this an SSO or key-connector account?)"))?;
        let user = crypto::decrypt_user_key(&p.master_key, &protected).map_err(|e| anyhow!("{e}"))?;
        let account = Account {
            region: p.region.clone(),
            base: p.base.clone(),
            urls: p.api.urls.clone(),
            email: p.email.clone(),
            kdf: Some(ok.kdf.unwrap_or(p.kdf)),
            salt: p.salt.clone(),
            protected_key: protected,
            private_key: ok.private_key.clone(),
            device_id: p.api.device_id.clone(),
            ..Default::default()
        };
        store.save_account(&account);
        store.save_tokens(&ok.tokens);
        let s2 = store.clone();
        p.api.on_tokens(move |t| s2.save_tokens(t));
        let s = Session { api: p.api.clone(), account: Mutex::new(account), keys: RwLock::new(Some(Arc::new(Keys { user, orgs: HashMap::new() }))), raw: Mutex::new(Value::Null), store, folders: Draft::default(), key_changed: AtomicBool::new(false), changes: AtomicU32::new(0) };
        Ok(s)
    }

    /// Logs in with a personal API key; the master password still decrypts the vault.
    pub async fn from_api_key(region: &str, base: &str, device_id: &str, device_name: &str, client_id: &str, secret: &str, password: Zeroizing<String>, store: Arc<dyn Store>) -> anyhow::Result<Session> {
        let urls = Urls::new(region, base)?;
        let api = Arc::new(Api::new(urls, device_id, device_name));
        let ok = match api.login_api_key(client_id, secret).await? {
            Login::Ok(ok) => ok,
            _ => bail!("the server asked for more than the API key"),
        };
        let sync = api.sync().await?;
        let profile = field(&sync, "profile").cloned().unwrap_or(Value::Null);
        let email = field_str(&profile, "email").ok_or_else(|| anyhow!("no e-mail address in the profile"))?;
        let (kdf, salt) = match ok.kdf {
            Some(k) => (k, None),
            None => api.prelogin(&email).await?,
        };
        let protected = ok.key.clone().or_else(|| field_str(&profile, "key")).ok_or_else(|| anyhow!("the server sent no account key"))?;
        let s = salt.clone().unwrap_or_else(|| email.trim().to_lowercase());
        let p2 = protected.clone();
        let user = tokio::task::spawn_blocking(move || -> anyhow::Result<SymKey> {
            let mk = kdf.derive(password.as_bytes(), s.as_bytes()).map_err(|e| anyhow!("{e}"))?;
            crypto::decrypt_user_key(&mk, &p2).map_err(|_| anyhow!("wrong master password"))
        })
        .await??;
        let account = Account { region: region.into(), base: base.into(), urls: api.urls.clone(), email, kdf: Some(kdf), salt, protected_key: protected, private_key: ok.private_key.clone().or_else(|| field_str(&profile, "privateKey")), device_id: device_id.into(), ..Default::default() };
        store.save_account(&account);
        store.save_tokens(&ok.tokens);
        let s2 = store.clone();
        api.on_tokens(move |t| s2.save_tokens(t));
        let session = Session { api, account: Mutex::new(account), keys: RwLock::new(Some(Arc::new(Keys { user, orgs: HashMap::new() }))), raw: Mutex::new(Value::Null), store, folders: Draft::default(), key_changed: AtomicBool::new(false), changes: AtomicU32::new(0) };
        session.apply_sync(sync)?;
        Ok(session)
    }

    pub fn account(&self) -> Account {
        self.account.lock().map(|a| a.clone()).unwrap_or_default()
    }

    pub fn keys(&self) -> Option<Arc<Keys>> {
        self.keys.read().ok().and_then(|k| k.clone())
    }

    pub fn unlocked(&self) -> bool {
        self.keys().is_some()
    }

    /// Forgets the keys (the decrypted vault is the UI's to drop).
    pub fn lock(&self) {
        if let Ok(mut k) = self.keys.write() {
            *k = None;
        }
    }

    /// The keys to save with, and what [Self::same_key] asks for (read together: both change under the one lock).
    fn keys_since(&self) -> Option<(Arc<Keys>, u32)> {
        let k = self.keys.read().ok()?;
        k.clone().map(|k| (k, self.changes.load(Ordering::SeqCst)))
    }

    /// Right before sending what was encrypted with the keys of `since`: a sync may have found another account key meanwhile.
    fn same_key(&self, since: u32) -> anyhow::Result<()> {
        if self.changes.load(Ordering::SeqCst) == since { Ok(()) } else { Err(api::KeyChanged.into()) }
    }

    /// Whether a sync locked this session for a new account key ([api::KeyChanged]). Says so once.
    pub fn take_key_changed(&self) -> bool {
        self.key_changed.swap(false, Ordering::SeqCst)
    }

    /// The user key, for wrapping it with a PIN or the fingerprint key.
    pub fn user_key(&self) -> Option<SymKey> {
        self.keys().map(|k| k.user.clone())
    }

    fn set_user_key(&self, user: SymKey) {
        let raw = self.raw.lock().map(|r| r.clone()).unwrap_or(Value::Null);
        let pk = self.account().private_key;
        let orgs = decrypt_org_keys(&raw, &user, pk.as_deref());
        if let Ok(mut k) = self.keys.write() {
            *k = Some(Arc::new(Keys { user, orgs }));
        }
    }

    /// Whether `password` is the master password (slow; any thread). Err: that couldn't be found out, which
    /// says nothing about the password.
    pub fn is_password(&self, password: &str) -> anyhow::Result<bool> {
        Ok(Self::key_from(&self.account(), password)?.is_some())
    }

    /// The user key of `a`; None: that isn't its master password.
    fn key_from(a: &Account, password: &str) -> anyhow::Result<Option<SymKey>> {
        if matches!(EncString::parse(&a.protected_key).map_err(|e| anyhow!("{e}"))?, EncString::Rsa { .. }) {
            bail!("no key to check with");
        }
        let mk = a.kdf().derive(password.as_bytes(), a.salt().as_bytes()).map_err(|e| anyhow!("{e}"))?;
        Ok(crypto::decrypt_user_key(&mk, &a.protected_key).ok())
    }

    /// Unlocks with the master password (slow; call from a blocking task). False: that isn't it; Err as in
    /// [Self::is_password].
    pub fn unlock_with_password(&self, password: &str) -> anyhow::Result<bool> {
        let user = Self::key_from(&self.account(), password)?;
        Ok(user.map(|u| self.set_user_key(u)).is_some())
    }

    /// Unlocks with a user key unwrapped by a PIN or the fingerprint. The key must open the account's
    /// own encrypted private key (or user key check), so a stale key after a key rotation is refused.
    pub fn unlock_with_key(&self, user: SymKey) -> anyhow::Result<()> {
        let a = self.account();
        if let Some(pk) = a.private_key.as_deref() {
            if another_key(pk, &user) {
                return Err(api::KeyChanged.into());
            }
            crypto::dec_bytes(pk, &user).map_err(|_| anyhow!("this key no longer opens the vault: use the master password"))?;
        }
        self.set_user_key(user);
        Ok(())
    }

    // ------------------------------------------------------------------------------- sync

    pub async fn sync(&self) -> anyhow::Result<()> {
        let r = match self.api.sync().await {
            Ok(v) => self.apply_sync(v),
            Err(e) => Err(e),
        };
        if r.as_ref().is_err_and(|e| e.is::<api::Refused>()) {
            let a = self.account.lock().ok().filter(|a| !a.refused).map(|mut a| {
                a.refused = true;
                a.clone()
            });
            if let Some(a) = a {
                self.store.save_account(&a);
            }
        }
        r
    }

    /// Logging out may delete the last items there are ([Account::refused]).
    pub fn may_be_last(&self) -> bool {
        self.account().refused && self.raw.lock().is_ok_and(|r| !rows(&r, "ciphers").is_empty())
    }

    fn apply_sync(&self, v: Value) -> anyhow::Result<()> {
        // (It goes over the vault saved on the phone: only a whole one.)
        if !field(&v, "ciphers").is_some_and(|c| c.is_array()) || !field(&v, "profile").is_some_and(|p| p.is_object()) {
            bail!("the server's answer isn't a vault");
        }
        let profile = field(&v, "profile").cloned().unwrap_or(Value::Null);
        let id = field_str(&profile, "id").unwrap_or_default();
        let mine = self.account().user_id;
        if id.is_empty() || (!mine.is_empty() && !id.eq_ignore_ascii_case(&mine)) {
            return Err(api::Refused("the server's answer is another account's vault".into()).into());
        }
        self.keep_copy(&v)?;
        let was = self.account().private_key;
        {
            let mut a = self.account.lock().map_err(|_| anyhow!("lock"))?;
            if let Some(e) = field_str(&profile, "email") {
                a.email = e;
            }
            a.name = field_str(&profile, "name").unwrap_or_default();
            a.user_id = id;
            a.refused = false;
            a.premium = field(&profile, "premium").and_then(|p| p.as_bool()).unwrap_or(false) || field(&profile, "premiumFromOrganization").and_then(|p| p.as_bool()).unwrap_or(false);
            if let Some(k) = field_str(&profile, "key") {
                a.protected_key = k;
            }
            if let Some(pk) = field_str(&profile, "privateKey") {
                a.private_key = Some(pk);
            }
            a.last_sync = api::now();
            self.store.save_account(&a);
        }
        // (Only once the whole vault is on the disk again.)
        if self.store.save_cache(&v) && matches!(self.store.load_copy(), SavedCopy::Here(c) if all_back(&c.vault, &v)) {
            self.store.drop_copy();
        }
        if let Ok(mut r) = self.raw.lock() {
            *r = v;
        }
        // (New organisations bring their keys. Locked meanwhile: nothing comes back.)
        if let Some(had) = self.keys() {
            let raw = self.raw.lock().map(|r| r.clone()).unwrap_or(Value::Null);
            let pk = self.account().private_key;
            let other = pk != was && pk.as_deref().is_some_and(|p| another_key(p, &had.user));
            let orgs = decrypt_org_keys(&raw, &had.user, pk.as_deref());
            if let Ok(mut k) = self.keys.write() {
                if other {
                    self.changes.fetch_add(1, Ordering::SeqCst);
                }
                if k.as_ref().is_some_and(|now| Arc::ptr_eq(now, &had)) {
                    *k = (!other).then(|| Arc::new(Keys { user: had.user.clone(), orgs }));
                }
            }
            // (What was saved with the key of before, nobody could open any more.)
            if other {
                self.key_changed.store(true, Ordering::SeqCst);
                return Err(api::KeyChanged.into());
            }
        } else if self.account().private_key != was {
            // (Locked, so nobody can tell which key it is: a save still under way doesn't go out.)
            self.changes.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }

    /// The server says the vault is empty and the phone still has items: they are put aside first, for the server may
    /// have lost its data. The copy goes by itself only once nothing in it can be lost any more ([all_back]).
    fn keep_copy(&self, answer: &Value) -> anyhow::Result<()> {
        let old = self.raw.lock().map(|r| r.clone()).map_err(|_| anyhow!("lock"))?;
        if !rows(answer, "ciphers").is_empty() {
            return Ok(());
        }
        // (Nothing is known of what is in it: it may open again later.)
        if !old.is_object() && self.store.has_cache() {
            bail!("the server says this vault is empty, and the offline copy can't be read now");
        }
        if rows(&old, "ciphers").is_empty() {
            return Ok(());
        }
        match self.store.load_copy() {
            // (Cut off right after putting it aside.)
            SavedCopy::Here(c) if c.vault == old => Ok(()),
            SavedCopy::None if self.store.save_copy(&VaultCopy { account: self.account(), vault: old }) => Ok(()),
            SavedCopy::None => bail!("the server says this vault is empty, and a copy couldn't be saved"),
            _ => bail!("the server says this vault is empty, and there is a saved copy already"),
        }
    }

    /// The saved copy, decrypted, with the key in use now or the master `password` it had then (slow; any thread).
    /// None: that doesn't open it.
    pub fn copied_vault(&self, password: Option<&str>) -> anyhow::Result<Option<Vault>> {
        let SavedCopy::Here(c) = self.store.load_copy() else { bail!("the saved copy can't be opened now") };
        let user = match password {
            Some(p) => Self::key_from(&c.account, p)?,
            None => self.user_key().filter(|k| match c.account.private_key.as_deref() {
                Some(pk) => crypto::dec_bytes(pk, k).is_ok(),
                None => rows(&c.vault, "ciphers").iter().filter(|i| field_str(i, "organizationId").is_none()).filter_map(|i| field_str(i, "name")).any(|n| crypto::dec(&n, k).is_ok()),
            }),
        };
        let Some(user) = user else { return Ok(None) };
        let orgs = decrypt_org_keys(&c.vault, &user, c.account.private_key.as_deref());
        Ok(Some(Self::vault_of(&c.vault, &c.account, &Keys { user, orgs })))
    }

    /// Everything decrypted (CPU work: call from a blocking task for big vaults).
    pub fn vault(&self) -> anyhow::Result<Vault> {
        let keys = self.keys().ok_or_else(|| anyhow!("locked"))?;
        let raw = self.raw.lock().map(|r| r.clone()).unwrap_or(Value::Null);
        Ok(Self::vault_of(&raw, &self.account(), &keys))
    }

    fn vault_of(raw: &Value, a: &Account, keys: &Keys) -> Vault {
        let mut v = Vault { email: a.email.clone(), name: a.name.clone(), premium: a.premium, ..Default::default() };
        let arr = |k: &str| field(raw, k).and_then(|x| x.as_array()).cloned().unwrap_or_default();
        for c in arr("ciphers") {
            v.items.push(model::decrypt_item(&c, keys));
        }
        v.items.sort_by_key(|a| a.name.to_lowercase());
        for f in arr("folders") {
            let name = field_str(&f, "name").and_then(|n| crypto::dec(&n, &keys.user).ok()).unwrap_or_default();
            v.folders.push(model::Folder { id: field_str(&f, "id").unwrap_or_default(), name });
        }
        v.folders.sort_by_key(|a| a.name.to_lowercase());
        let profile = field(raw, "profile").cloned().unwrap_or(Value::Null);
        if let Some(list) = field(&profile, "organizations").and_then(|o| o.as_array()) {
            for o in list {
                v.orgs.push(model::Organization { id: field_str(o, "id").unwrap_or_default(), name: field_str(o, "name").unwrap_or_default(), enabled: field(o, "enabled").and_then(|e| e.as_bool()).unwrap_or(true) });
            }
        }
        for c in arr("collections") {
            let org = field_str(&c, "organizationId").unwrap_or_default();
            let name = keys.orgs.get(&org).and_then(|k| field_str(&c, "name").and_then(|n| crypto::dec(&n, k).ok())).unwrap_or_default();
            v.collections.push(model::Collection {
                id: field_str(&c, "id").unwrap_or_default(),
                org_id: org,
                name,
                read_only: field(&c, "readOnly").and_then(|x| x.as_bool()).unwrap_or(false),
                hide_passwords: field(&c, "hidePasswords").and_then(|x| x.as_bool()).unwrap_or(false),
            });
        }
        v.collections.sort_by_key(|a| a.name.to_lowercase());
        for s in arr("sends") {
            v.sends.push(model::decrypt_send(&s, &keys.user));
        }
        v.sends.sort_by_key(|a| a.name.to_lowercase());
        v
    }

    fn update_raw(&self, list: &str, id: &str, new: Option<Value>) {
        let Ok(mut r) = self.raw.lock() else { return };
        if !r.is_object() {
            *r = json!({});
        }
        let key = r.as_object().and_then(|o| o.keys().find(|k| k.eq_ignore_ascii_case(list)).cloned()).unwrap_or_else(|| list.to_string());
        let arr = r.as_object_mut().map(|o| o.entry(key).or_insert_with(|| json!([])));
        let Some(Value::Array(arr)) = arr else { return };
        arr.retain(|x| field_str(x, "id").as_deref() != Some(id));
        if let Some(n) = new {
            arr.push(n);
        }
        self.store.save_cache(&r);
    }

    /// A change whose answer got lost: syncs, and `look` finds in the vault what the server made of it.
    /// Without a sync it stays `Unsure`.
    async fn sure(&self, r: anyhow::Result<Value>, look: impl Fn(&Value) -> Option<Value>) -> anyhow::Result<Value> {
        match r {
            Err(e) if e.is::<Unsure>() => {
                if self.sync().await.is_err() {
                    return Err(e);
                }
                let raw = self.raw.lock().map(|r| r.clone()).map_err(|_| anyhow!("lock"))?;
                look(&raw).ok_or_else(|| anyhow!("the server didn't get it. Try again"))
            }
            r => r,
        }
    }

    /// Makes something new for a draft: a lost answer is looked up, and remembered for the draft's next try.
    async fn create(&self, list: &'static str, path: &str, body: Value, enc_name: &str, draft: &Draft) -> anyhow::Result<Value> {
        let r = answered(self.api.call(Method::POST, path, Some(body)).await, |v| field_str(v, "id").is_some());
        if r.as_ref().is_err_and(|e| e.is::<Unsure>()) {
            draft.add(enc_name);
        }
        let r = self.sure(r, |raw| named(raw, list, enc_name)).await?;
        // It's there: the draft is done, and whatever is saved next is something else.
        draft.forget();
        Ok(r)
    }

    /// What an earlier try of this very draft did make after all, when `same` says it can be used.
    async fn made_before(&self, list: &'static str, draft: &Draft, same: impl Fn(&Value) -> bool) -> anyhow::Result<Option<Value>> {
        let names = draft.names();
        if names.is_empty() {
            return Ok(None);
        }
        self.sync().await?;
        let raw = self.raw.lock().map(|r| r.clone()).map_err(|_| anyhow!("lock"))?;
        Ok(names.iter().rev().filter_map(|n| named(&raw, list, n)).find(|c| field_str(c, "deletedDate").is_none() && same(c)))
    }

    fn raw_item(&self, id: &str) -> Option<Value> {
        let r = self.raw.lock().ok()?;
        field(&r, "ciphers")?.as_array()?.iter().find(|c| field_str(c, "id").as_deref() == Some(id)).cloned()
    }

    fn decrypt_one(&self, raw: &Value) -> anyhow::Result<Item> {
        let keys = self.keys().ok_or_else(|| anyhow!("locked"))?;
        Ok(model::decrypt_item(raw, &keys))
    }

    // ------------------------------------------------------------------------------- items

    /// Creates or updates an item. New organisation items need at least one collection.
    pub async fn save_item(&self, item: &Item, collections: &[String], draft: &Draft) -> anyhow::Result<Item> {
        let (keys, since) = self.keys_since().ok_or_else(|| anyhow!("locked"))?;
        let mut again: Item;
        let mut item = item;
        if item.id.is_empty() {
            let same = |c: &Value| {
                let x = model::decrypt_item(c, &keys);
                // (Neither its type nor its owner can change afterwards.)
                x.kind == item.kind && x.org_id == item.org_id.clone().filter(|o| !o.is_empty())
            };
            if let Some(c) = self.made_before("ciphers", draft, same).await? {
                // Saved after all: what was typed since goes into that one, not into a second.
                again = item.clone();
                again.id = field_str(&c, "id").unwrap_or_default();
                again.raw = c;
                item = &again;
            }
        }
        let mut body = model::encrypt_item(item, &keys).map_err(|e| anyhow!("{e}"))?;
        let enc_name = field_str(&body, "name").unwrap_or_default();
        // Newer servers check whose keys encrypted it (Vaultwarden requires the field).
        let uid = self.account().user_id;
        if !uid.is_empty() {
            body["encryptedFor"] = json!(uid);
        }
        self.same_key(since)?;
        let res = if item.id.is_empty() {
            if item.org_id.as_deref().is_some_and(|o| !o.is_empty()) {
                if collections.is_empty() {
                    bail!("pick at least one collection");
                }
                self.create("ciphers", "/ciphers/create", json!({ "cipher": body, "collectionIds": collections }), &enc_name, draft).await?
            } else {
                self.create("ciphers", "/ciphers", body, &enc_name, draft).await?
            }
        } else {
            // (Its name on the server changes with this: should the answer get lost, the next try finds it by the new one.)
            draft.add(&enc_name);
            let r = answered(self.api.call(Method::PUT, &format!("/ciphers/{}", item.id), Some(body)).await, |v| field_str(v, "id").is_some());
            let r = self.sure(r, |raw| named(raw, "ciphers", &enc_name)).await?;
            draft.forget();
            r
        };
        let id = field_str(&res, "id").ok_or_else(|| anyhow!("the server didn't return the item"))?;
        self.update_raw("ciphers", &id, Some(res.clone()));
        self.decrypt_one(&res)
    }

    pub async fn set_collections(&self, id: &str, collections: &[String]) -> anyhow::Result<()> {
        let res = self.api.call(Method::PUT, &format!("/ciphers/{id}/collections_v2"), Some(json!({ "collectionIds": collections }))).await;
        // Out of every collection you can see: "unavailable", and gone from your vault. Anything else without
        // the item doesn't say what happened.
        let gone = |v: &Value| field(v, "unavailable").and_then(|x| x.as_bool()) == Some(true);
        let res = res.and_then(|v| if gone(&v) || field(&v, "cipher").is_some_and(|c| c.is_object()) { Ok(v) } else { Err(Unsure.into()) });
        let res = self
            .sure(res, |raw| match by_id(raw, "ciphers", id) {
                None => Some(json!({ "unavailable": true })),
                Some(c) => {
                    let mut now: Vec<String> = field(&c, "collectionIds").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
                    let mut want = collections.to_vec();
                    now.sort();
                    want.sort();
                    (now == want).then(|| json!({ "cipher": c }))
                }
            })
            .await?;
        match field(&res, "cipher") {
            Some(c) if c.is_object() => self.update_raw("ciphers", id, Some(c.clone())),
            _ => self.update_raw("ciphers", id, None),
        }
        Ok(())
    }

    /// To the trash (kept 30 days by the server).
    pub async fn trash(&self, id: &str) -> anyhow::Result<()> {
        let r = self.api.call(Method::PUT, &format!("/ciphers/{id}/delete"), None).await;
        self.sure(r, |raw| match by_id(raw, "ciphers", id) {
            Some(c) if field(&c, "deletedDate").is_none() => None,
            _ => Some(Value::Null),
        })
        .await?;
        if let Some(mut c) = self.raw_item(id) {
            c["deletedDate"] = json!(api::iso_now());
            self.update_raw("ciphers", id, Some(c));
        }
        Ok(())
    }

    pub async fn restore(&self, id: &str) -> anyhow::Result<()> {
        let res = self.api.call(Method::PUT, &format!("/ciphers/{id}/restore"), None).await;
        let res = self.sure(res, |raw| by_id(raw, "ciphers", id).filter(|c| field(c, "deletedDate").is_none())).await?;
        if res.is_object() {
            self.update_raw("ciphers", id, Some(res));
        } else if let Some(mut c) = self.raw_item(id) {
            c["deletedDate"] = Value::Null;
            self.update_raw("ciphers", id, Some(c));
        }
        Ok(())
    }

    async fn delete(&self, list: &'static str, id: &str) -> anyhow::Result<()> {
        let r = self.api.call(Method::DELETE, &format!("/{list}/{id}"), None).await;
        self.sure(r, |raw| if by_id(raw, list, id).is_none() { Some(Value::Null) } else { None }).await.map(|_| ())
    }

    pub async fn delete_forever(&self, id: &str) -> anyhow::Result<()> {
        self.delete("ciphers", id).await?;
        self.update_raw("ciphers", id, None);
        Ok(())
    }

    // ------------------------------------------------------------------------------- folders

    pub async fn save_folder(&self, id: Option<&str>, name: &str) -> anyhow::Result<()> {
        let (keys, since) = self.keys_since().ok_or_else(|| anyhow!("locked"))?;
        let before = match id {
            Some(_) => None,
            None => self.made_before("folders", &self.folders, |c| field_str(c, "name").and_then(|n| crypto::dec(&n, &keys.user).ok()).as_deref() == Some(name.trim())).await?,
        };
        let enc_name = crypto::enc(name.trim(), &keys.user);
        let body = json!({ "name": enc_name });
        self.same_key(since)?;
        let res = match (id, before) {
            (Some(id), _) => {
                let r = answered(self.api.call(Method::PUT, &format!("/folders/{id}"), Some(body)).await, |v| field_str(v, "id").is_some());
                self.sure(r, |raw| named(raw, "folders", &enc_name)).await?
            }
            (None, Some(f)) => {
                self.folders.forget();
                f
            }
            (None, None) => self.create("folders", "/folders", body, &enc_name, &self.folders).await?,
        };
        let fid = field_str(&res, "id").ok_or_else(|| anyhow!("the server didn't return the folder"))?;
        self.update_raw("folders", &fid, Some(res));
        Ok(())
    }

    pub async fn delete_folder(&self, id: &str) -> anyhow::Result<()> {
        self.delete("folders", id).await?;
        self.update_raw("folders", id, None);
        // Its items move to "No folder" on the server; do the same here.
        let ids: Vec<Value> = {
            let r = self.raw.lock().map_err(|_| anyhow!("lock"))?;
            field(&r, "ciphers").and_then(|c| c.as_array()).map(|a| a.iter().filter(|c| field_str(c, "folderId").as_deref() == Some(id)).cloned().collect()).unwrap_or_default()
        };
        for mut c in ids {
            c["folderId"] = Value::Null;
            if let Some(cid) = field_str(&c, "id") {
                self.update_raw("ciphers", &cid, Some(c));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------- attachments

    fn attachment_key(&self, item_raw: &Value, enc_key: &str) -> anyhow::Result<SymKey> {
        let keys = self.keys().ok_or_else(|| anyhow!("locked"))?;
        let ik = model::item_key(item_raw, &keys).map_err(|e| anyhow!("{e}"))?;
        if enc_key.is_empty() {
            return Ok(ik);
        }
        SymKey::from_bytes(&crypto::dec_bytes(enc_key, &ik).map_err(|e| anyhow!("{e}"))?).map_err(|e| anyhow!("{e}"))
    }

    /// Downloads and decrypts an attachment.
    pub async fn download_attachment(&self, item_id: &str, attachment_id: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let raw = self.raw_item(item_id).ok_or_else(|| anyhow!("item not found"))?;
        let meta = self.api.call(Method::GET, &format!("/ciphers/{item_id}/attachment/{attachment_id}"), None).await?;
        let url = field_str(&meta, "url").ok_or_else(|| anyhow!("no download address"))?;
        let enc_key = field_str(&meta, "key").unwrap_or_default();
        let key = self.attachment_key(&raw, &enc_key)?;
        let data = self.api.download(&url).await?;
        let plain = tokio::task::spawn_blocking(move || crypto::decrypt_buffer(&data, &key)).await?.map_err(|e| anyhow!("{e}"))?;
        Ok(plain)
    }

    pub async fn upload_attachment(&self, item_id: &str, file_name: &str, data: Vec<u8>) -> anyhow::Result<()> {
        let raw = self.raw_item(item_id).ok_or_else(|| anyhow!("item not found"))?;
        let (keys, since) = self.keys_since().ok_or_else(|| anyhow!("locked"))?;
        let ik = model::item_key(&raw, &keys).map_err(|e| anyhow!("{e}"))?;
        let ak = SymKey::generate();
        let enc_key = EncString::encrypt(&ak.to_bytes(), &ik).to_string();
        let enc_name = crypto::enc(file_name, &ik);
        let ak2 = ak.clone();
        let body = tokio::task::spawn_blocking(move || crypto::encrypt_buffer(&data, &ak2)).await?;
        self.same_key(since)?;
        let res = self.api.call(Method::POST, &format!("/ciphers/{item_id}/attachment/v2"), Some(json!({ "key": enc_key, "fileName": enc_name, "fileSize": body.len(), "adminRequest": false }))).await;
        // Without an answer there's no place to send the file to: an entry it did make is taken away again.
        let lost = res.as_ref().is_err_and(|e| e.is::<Unsure>());
        let res = self
            .sure(res, |raw| {
                let c = by_id(raw, "ciphers", item_id)?;
                field(&c, "attachments")?.as_array()?.iter().find(|a| field_str(a, "fileName").as_deref() == Some(&enc_name)).cloned()
            })
            .await?;
        if lost {
            self.delete_attachment(item_id, &field_str(&res, "id").unwrap_or_default()).await?;
            bail!("the server didn't get it. Try again");
        }
        let att_id = field_str(&res, "attachmentId").ok_or_else(|| anyhow!("the server didn't accept the attachment"))?;
        let url = field_str(&res, "url").unwrap_or_default();
        let sent = if api::field_i64(&res, "fileUploadType").unwrap_or(0) == 1 { self.api.upload_azure(&url, body).await } else { self.api.upload(&format!("/ciphers/{item_id}/attachment/{att_id}"), &enc_name, body).await };
        if let Err(e) = sent {
            // No entry without its file, and no second one after another try.
            self.delete_attachment(item_id, &att_id).await?;
            return Err(if e.is::<Unsure>() { anyhow!("the server didn't get it. Try again") } else { e });
        }
        if let Some(c) = field(&res, "cipherResponse").filter(|c| c.is_object()) {
            self.update_raw("ciphers", item_id, Some(c.clone()));
        }
        // The answer may predate the upload: fetch the item again.
        if let Ok(c) = self.api.call(Method::GET, &format!("/ciphers/{item_id}"), None).await {
            if c.is_object() {
                self.update_raw("ciphers", item_id, Some(c));
            }
        }
        Ok(())
    }

    pub async fn delete_attachment(&self, item_id: &str, attachment_id: &str) -> anyhow::Result<()> {
        self.api.call(Method::DELETE, &format!("/ciphers/{item_id}/attachment/{attachment_id}"), None).await?;
        if let Ok(c) = self.api.call(Method::GET, &format!("/ciphers/{item_id}"), None).await {
            if c.is_object() {
                self.update_raw("ciphers", item_id, Some(c));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------- Send

    /// The link to share: the start for this server, the access id and the key (base64url).
    pub fn send_link(&self, s: &model::Send) -> String {
        format!("{}{}/{}", self.account().urls.send, s.access_id, crypto::b64url(&s.secret))
    }

    /// Creates or edits a Send. `file`: (name, contents) for a new file Send. `password`: Some("") keeps
    /// the existing one, Some(x) sets x, None removes it.
    pub async fn save_send(&self, s: &model::Send, file: Option<(String, Vec<u8>)>, password: Option<&str>, draft: &Draft) -> anyhow::Result<model::Send> {
        let (keys, since) = self.keys_since().ok_or_else(|| anyhow!("locked"))?;
        let secret: Vec<u8> = if s.secret.len() == 16 { s.secret.clone() } else { crypto::random_bytes::<16>().to_vec() };
        let key = SymKey::shareable(&secret, "send", Some("send"));
        let opt = |v: &str| if v.is_empty() { Value::Null } else { Value::String(crypto::enc(v, &key)) };
        let pw = match password {
            Some("") if s.has_password => Value::Null,
            Some(p) if !p.is_empty() => Value::String(crypto::send_password_hash(p, &secret)),
            _ => Value::Null,
        };
        let keep_pw = password == Some("") && s.has_password;
        let auth = if keep_pw || !pw.is_null() { 1 } else { 2 };
        let mut body = json!({
            "type": s.kind,
            "authType": auth,
            "key": EncString::encrypt(&secret, &keys.user).to_string(),
            "name": crypto::enc(&s.name, &key),
            "notes": opt(&s.notes),
            "maxAccessCount": s.max_access,
            "expirationDate": s.expiration,
            "deletionDate": s.deletion,
            "disabled": s.disabled,
            "hideEmail": s.hide_email,
            "password": pw,
        });
        if s.kind == 0 {
            body["text"] = json!({ "text": opt(&s.text), "hidden": s.hidden });
        }
        let res = if s.id.is_empty() {
            match file {
                Some((name, data)) if s.kind == 1 => {
                    let enc_name = crypto::enc(&name, &key);
                    let k2 = key.clone();
                    let enc = tokio::task::spawn_blocking(move || crypto::encrypt_buffer(&data, &k2)).await?;
                    body["file"] = json!({ "fileName": enc_name });
                    body["fileLength"] = json!(enc.len());
                    let send_name = field_str(&body, "name").unwrap_or_default();
                    self.same_key(since)?;
                    let r = answered(self.api.call(Method::POST, "/sends/file/v2", Some(body)).await, |v| field(v, "sendResponse").is_some_and(|x| field_str(x, "id").is_some()));
                    let lost = r.as_ref().is_err_and(|e| e.is::<Unsure>());
                    let r = self.sure(r, |raw| named(raw, "sends", &send_name)).await?;
                    if lost {
                        // (As with attachments: nowhere to send the file to.)
                        self.delete_send(&field_str(&r, "id").unwrap_or_default()).await?;
                        bail!("the server didn't get it. Try again");
                    }
                    let send = field(&r, "sendResponse").cloned().ok_or_else(|| anyhow!("the server didn't accept the file"))?;
                    let url = field_str(&r, "url").unwrap_or_default();
                    let sent = if api::field_i64(&r, "fileUploadType").unwrap_or(0) == 1 { self.api.upload_azure(&url, enc).await } else { self.api.upload(&url, &enc_name, enc).await };
                    if let Err(e) = sent {
                        self.delete_send(&field_str(&send, "id").unwrap_or_default()).await?;
                        return Err(if e.is::<Unsure>() { anyhow!("the server didn't get it. Try again") } else { e });
                    }
                    send
                }
                _ if s.kind == 1 => bail!("pick a file"),
                _ => {
                    let send_name = field_str(&body, "name").unwrap_or_default();
                    match self.made_before("sends", draft, |c| model::decrypt_send(c, &keys.user).kind == s.kind).await? {
                        // Made after all: it gets what was typed since. Its link keeps its own secret.
                        Some(c) => {
                            let old = model::decrypt_send(&c, &keys.user);
                            let mut again = s.clone();
                            (again.id, again.access_id, again.secret, again.has_password) = (old.id.clone(), old.access_id.clone(), old.secret.clone(), old.has_password);
                            return Box::pin(self.save_send(&again, None, password, draft)).await;
                        }
                        None => {
                            self.same_key(since)?;
                            self.create("sends", "/sends", body, &send_name, draft).await?
                        }
                    }
                }
            }
        } else {
            if s.kind == 1 {
                // A file Send's file can't change; the server keeps the file part as it is.
                body["file"] = Value::Null;
            }
            let send_name = field_str(&body, "name").unwrap_or_default();
            self.same_key(since)?;
            let r = answered(self.api.call(Method::PUT, &format!("/sends/{}", s.id), Some(body)).await, |v| field_str(v, "id").is_some());
            let r = self.sure(r, |raw| named(raw, "sends", &send_name)).await?;
            draft.forget();
            if password.is_none() && s.has_password {
                let r = self.api.call(Method::PUT, &format!("/sends/{}/remove-password", s.id), None).await;
                self.sure(r, |raw| by_id(raw, "sends", &s.id).filter(|c| field(c, "password").is_none())).await?
            } else {
                r
            }
        };
        let id = field_str(&res, "id").ok_or_else(|| anyhow!("the server didn't return the Send"))?;
        self.update_raw("sends", &id, Some(res.clone()));
        Ok(model::decrypt_send(&res, &keys.user))
    }

    pub async fn delete_send(&self, id: &str) -> anyhow::Result<()> {
        self.delete("sends", id).await?;
        self.update_raw("sends", id, None);
        Ok(())
    }

    /// Forgets the keys and tokens (the app deletes what it kept).
    pub fn logout(&self) {
        self.lock();
        self.api.set_tokens(Tokens::default());
    }
}

/// The PIN key wraps the user key like Bitwarden's PIN unlock: the account's KDF over the PIN with
/// the e-mail (salt) as salt, stretched, then AES-256-CBC-HMAC (pinKeyEncryptedUserKey).
pub fn pin_protect(pin: &str, account: &Account, user: &SymKey) -> anyhow::Result<String> {
    let k = account.kdf().derive(pin.as_bytes(), account.salt().as_bytes()).map_err(|e| anyhow!("{e}"))?;
    Ok(crypto::protect_user_key(&k, user))
}

pub fn pin_unlock(pin: &str, account: &Account, protected: &str) -> anyhow::Result<SymKey> {
    let k = account.kdf().derive(pin.as_bytes(), account.salt().as_bytes()).map_err(|e| anyhow!("{e}"))?;
    crypto::decrypt_user_key(&k, protected).context("wrong PIN")
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;

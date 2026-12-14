// SPDX-License-Identifier: GPL-3.0-only
//! The vault's contents, decrypted (CipherView, FolderView, CollectionView, SendView in the SDK), and
//! the way back: an edited item encrypted into the request the server takes.
//!
//! An item keeps the encrypted JSON it came from (`raw`). Saving starts from it, so whatever
//! VaultCtrl doesn't edit (passkeys, an item's own key, newer fields) goes back to the server untouched.

use std::collections::HashMap;

use serde_json::{Map, Value, json};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::api::{field, field_i64, field_str};
use super::crypto::{self, CryptoError, EncString, SymKey};

pub const LOGIN: u8 = 1;
pub const NOTE: u8 = 2;
pub const CARD: u8 = 3;
pub const IDENTITY: u8 = 4;
pub const SSH_KEY: u8 = 5;
pub const BANK_ACCOUNT: u8 = 6;
pub const DRIVERS_LICENSE: u8 = 7;
pub const PASSPORT: u8 = 8;

/// The JSON object holding a type's own fields.
pub fn type_key(kind: u8) -> &'static str {
    match kind {
        LOGIN => "login",
        NOTE => "secureNote",
        CARD => "card",
        IDENTITY => "identity",
        SSH_KEY => "sshKey",
        BANK_ACCOUNT => "bankAccount",
        DRIVERS_LICENSE => "driversLicense",
        PASSPORT => "passport",
        _ => "",
    }
}

/// The user key and the organisations' keys.
pub struct Keys {
    pub user: SymKey,
    pub orgs: HashMap<String, SymKey>,
}

impl Keys {
    pub fn for_org(&self, org: Option<&str>) -> Option<&SymKey> {
        match org.filter(|o| !o.is_empty()) {
            Some(o) => self.orgs.get(o),
            None => Some(&self.user),
        }
    }
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Uri {
    pub uri: String,
    /// None: the default (base domain); 0 domain, 1 host, 2 starts with, 3 exact, 4 regex, 5 never.
    pub match_type: Option<u8>,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Login {
    pub username: String,
    pub password: String,
    pub totp: String,
    pub uris: Vec<Uri>,
    pub password_revision: String,
    /// Passkeys stored with the login (kept as they are; VaultCtrl can't use them).
    pub passkeys: usize,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Card {
    pub cardholder_name: String,
    pub brand: String,
    pub number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub code: String,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    pub title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub address1: String,
    pub address2: String,
    pub address3: String,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    pub company: String,
    pub email: String,
    pub phone: String,
    pub ssn: String,
    pub username: String,
    pub passport_number: String,
    pub license_number: String,
}

pub const IDENTITY_FIELDS: [&str; 18] = ["title", "firstName", "middleName", "lastName", "address1", "address2", "address3", "city", "state", "postalCode", "country", "company", "email", "phone", "ssn", "username", "passportNumber", "licenseNumber"];

impl Identity {
    pub fn get_mut(&mut self, k: &str) -> Option<&mut String> {
        Some(match k {
            "title" => &mut self.title,
            "firstName" => &mut self.first_name,
            "middleName" => &mut self.middle_name,
            "lastName" => &mut self.last_name,
            "address1" => &mut self.address1,
            "address2" => &mut self.address2,
            "address3" => &mut self.address3,
            "city" => &mut self.city,
            "state" => &mut self.state,
            "postalCode" => &mut self.postal_code,
            "country" => &mut self.country,
            "company" => &mut self.company,
            "email" => &mut self.email,
            "phone" => &mut self.phone,
            "ssn" => &mut self.ssn,
            "username" => &mut self.username,
            "passportNumber" => &mut self.passport_number,
            "licenseNumber" => &mut self.license_number,
            _ => return None,
        })
    }
    pub fn get(&self, k: &str) -> &str {
        match k {
            "title" => &self.title,
            "firstName" => &self.first_name,
            "middleName" => &self.middle_name,
            "lastName" => &self.last_name,
            "address1" => &self.address1,
            "address2" => &self.address2,
            "address3" => &self.address3,
            "city" => &self.city,
            "state" => &self.state,
            "postalCode" => &self.postal_code,
            "country" => &self.country,
            "company" => &self.company,
            "email" => &self.email,
            "phone" => &self.phone,
            "ssn" => &self.ssn,
            "username" => &self.username,
            "passportNumber" => &self.passport_number,
            "licenseNumber" => &self.license_number,
            _ => "",
        }
    }
    pub fn full_name(&self) -> String {
        [&self.title, &self.first_name, &self.middle_name, &self.last_name].iter().filter(|s| !s.is_empty()).map(|s| s.as_str()).collect::<Vec<_>>().join(" ")
    }
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct SshKey {
    pub private_key: String,
    pub public_key: String,
    pub fingerprint: String,
}

/// A field of a type VaultCtrl shows as a plain list (bank account, driver's licence, passport).
#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Extra {
    pub key: String,
    pub value: String,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    pub name: String,
    pub value: String,
    /// 0 text, 1 hidden, 2 checkbox, 3 linked.
    pub kind: u8,
    pub linked_id: Option<u32>,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct HistoryEntry {
    pub password: String,
    pub last_used: String,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Attachment {
    pub id: String,
    pub file_name: String,
    pub size: u64,
    pub size_name: String,
    /// The attachment's own key, still encrypted with the item's key.
    pub key: String,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Item {
    pub id: String,
    pub org_id: Option<String>,
    pub folder_id: Option<String>,
    pub collection_ids: Vec<String>,
    pub kind: u8,
    pub name: String,
    pub notes: String,
    pub favorite: bool,
    /// Ask for the master password again before showing or copying secrets.
    pub reprompt: bool,
    pub login: Login,
    pub card: Card,
    pub identity: Identity,
    pub ssh: SshKey,
    pub extra: Vec<Extra>,
    pub fields: Vec<Field>,
    pub history: Vec<HistoryEntry>,
    pub attachments: Vec<Attachment>,
    pub deleted: Option<String>,
    pub revision: String,
    pub created: String,
    /// The account may change it (false for read-only collections).
    pub edit: bool,
    /// Passwords may be shown (collections can hide them).
    pub view_password: bool,
    /// Some part couldn't be decrypted.
    pub broken: bool,
    #[zeroize(skip)]
    pub raw: Value,
}

impl Item {
    pub fn new(kind: u8) -> Item {
        let mut it = Item::default();
        it.kind = kind;
        it.edit = true;
        it.view_password = true;
        it
    }

    /// The second line in lists: the username, the card's brand and last digits, the name…
    pub fn subtitle(&self) -> String {
        match self.kind {
            LOGIN => self.login.username.clone(),
            CARD => {
                let n = &self.card.number;
                let last: String = n.chars().rev().take(4).collect::<Vec<_>>().into_iter().rev().collect();
                match (self.card.brand.is_empty(), last.is_empty()) {
                    (false, false) => format!("{}, *{last}", self.card.brand),
                    (true, false) => format!("*{last}"),
                    _ => self.card.brand.clone(),
                }
            }
            IDENTITY => self.identity.full_name(),
            SSH_KEY => self.ssh.fingerprint.clone(),
            _ => String::new(),
        }
    }

    /// Text a search matches against.
    pub fn matches(&self, q: &str) -> bool {
        let q = q.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        let mut hay = vec![self.name.to_lowercase(), self.subtitle().to_lowercase()];
        if self.kind == LOGIN {
            hay.extend(self.login.uris.iter().map(|u| u.uri.to_lowercase()));
        }
        if self.kind == NOTE {
            hay.push(self.notes.to_lowercase());
        }
        hay.iter().any(|h| h.contains(&q)) || self.id == q
    }

    /// The host of the first website, for the icon and quick search.
    pub fn host(&self) -> Option<String> {
        self.login.uris.iter().find_map(|u| {
            let s = u.uri.trim();
            let s = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
            url::Url::parse(&s).ok().filter(|u| matches!(u.scheme(), "http" | "https")).and_then(|u| u.host_str().map(str::to_string))
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct Folder {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug, Default)]
pub struct Collection {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub read_only: bool,
    pub hide_passwords: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Clone, Default, Debug, Zeroize, ZeroizeOnDrop)]
pub struct Send {
    pub id: String,
    pub access_id: String,
    /// 0 text, 1 file.
    pub kind: u8,
    pub name: String,
    pub notes: String,
    pub text: String,
    pub hidden: bool,
    pub file_name: String,
    pub file_size: String,
    /// The 16-byte secret in the link.
    pub secret: Vec<u8>,
    pub max_access: Option<i64>,
    pub access_count: i64,
    pub has_password: bool,
    pub disabled: bool,
    pub hide_email: bool,
    pub revision: String,
    pub expiration: Option<String>,
    pub deletion: String,
    pub broken: bool,
}

/// Everything decrypted after a sync.
#[derive(Default)]
pub struct Vault {
    pub items: Vec<Item>,
    pub folders: Vec<Folder>,
    pub collections: Vec<Collection>,
    pub orgs: Vec<Organization>,
    pub sends: Vec<Send>,
    pub email: String,
    pub name: String,
    pub premium: bool,
}

// ---------------------------------------------------------------------------------------- decrypting

struct Dec<'a> {
    key: &'a SymKey,
    broken: bool,
}

impl Dec<'_> {
    fn s(&mut self, v: &Value, name: &str) -> String {
        match field_str(v, name) {
            Some(es) => match crypto::dec(&es, self.key) {
                Ok(s) => s,
                Err(_) => {
                    self.broken = true;
                    String::new()
                }
            },
            None => String::new(),
        }
    }
}

/// The key an item is encrypted with: its own key (if it has one) or its organisation's or the user's.
pub fn item_key(raw: &Value, keys: &Keys) -> Result<SymKey, CryptoError> {
    let base = keys.for_org(field_str(raw, "organizationId").as_deref()).ok_or(CryptoError::WrongKey)?;
    match field_str(raw, "key") {
        Some(k) => SymKey::from_bytes(&EncString::parse(&k)?.decrypt_bytes(base)?),
        None => Ok(base.clone()),
    }
}

pub fn decrypt_item(raw: &Value, keys: &Keys) -> Item {
    let mut it = Item::default();
    it.id = field_str(raw, "id").unwrap_or_default();
    it.org_id = field_str(raw, "organizationId");
    it.folder_id = field_str(raw, "folderId");
    it.collection_ids = field(raw, "collectionIds").and_then(|c| c.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
    it.kind = field_i64(raw, "type").unwrap_or(0) as u8;
    it.favorite = field(raw, "favorite").and_then(|v| v.as_bool()).unwrap_or(false);
    it.reprompt = field_i64(raw, "reprompt").unwrap_or(0) == 1;
    it.deleted = field_str(raw, "deletedDate");
    it.revision = field_str(raw, "revisionDate").unwrap_or_default();
    it.created = field_str(raw, "creationDate").unwrap_or_default();
    it.edit = field(raw, "edit").and_then(|v| v.as_bool()).unwrap_or(true);
    it.view_password = field(raw, "viewPassword").and_then(|v| v.as_bool()).unwrap_or(true);
    it.raw = raw.clone();
    let key = match item_key(raw, keys) {
        Ok(k) => k,
        Err(_) => {
            it.broken = true;
            it.name = String::new();
            return it;
        }
    };
    let mut d = Dec { key: &key, broken: false };
    it.name = d.s(raw, "name");
    it.notes = d.s(raw, "notes");
    let tk = type_key(it.kind);
    let empty = Value::Null;
    let t = if tk.is_empty() { &empty } else { field(raw, tk).unwrap_or(&empty) };
    match it.kind {
        LOGIN => {
            it.login.username = d.s(t, "username");
            it.login.password = d.s(t, "password");
            it.login.totp = d.s(t, "totp");
            it.login.password_revision = field_str(t, "passwordRevisionDate").unwrap_or_default();
            it.login.passkeys = field(t, "fido2Credentials").and_then(|f| f.as_array()).map(|a| a.len()).unwrap_or(0);
            if let Some(uris) = field(t, "uris").and_then(|u| u.as_array()) {
                for u in uris {
                    it.login.uris.push(Uri { uri: d.s(u, "uri"), match_type: field_i64(u, "match").map(|m| m as u8) });
                }
            }
        }
        CARD => {
            it.card = Card { cardholder_name: d.s(t, "cardholderName"), brand: d.s(t, "brand"), number: d.s(t, "number"), exp_month: d.s(t, "expMonth"), exp_year: d.s(t, "expYear"), code: d.s(t, "code") };
        }
        IDENTITY => {
            for k in IDENTITY_FIELDS {
                let v = d.s(t, k);
                if let Some(f) = it.identity.get_mut(k) {
                    *f = v;
                }
            }
        }
        SSH_KEY => {
            it.ssh = SshKey { private_key: d.s(t, "privateKey"), public_key: d.s(t, "publicKey"), fingerprint: d.s(t, "keyFingerprint") };
        }
        NOTE => {}
        _ => {
            if let Some(o) = t.as_object() {
                for (k, v) in o {
                    if let Some(s) = v.as_str() {
                        let value = if EncString::parse(s).is_ok() && s.contains('|') { d.s(t, k) } else { s.to_string() };
                        it.extra.push(Extra { key: k.clone(), value });
                    }
                }
            }
        }
    }
    if let Some(fs) = field(raw, "fields").and_then(|f| f.as_array()) {
        for f in fs {
            it.fields.push(Field { name: d.s(f, "name"), value: d.s(f, "value"), kind: field_i64(f, "type").unwrap_or(0) as u8, linked_id: field_i64(f, "linkedId").map(|x| x as u32) });
        }
    }
    if let Some(hs) = field(raw, "passwordHistory").and_then(|f| f.as_array()) {
        for h in hs {
            it.history.push(HistoryEntry { password: d.s(h, "password"), last_used: field_str(h, "lastUsedDate").unwrap_or_default() });
        }
        it.history.sort_by(|a, b| b.last_used.cmp(&a.last_used));
    }
    if let Some(atts) = field(raw, "attachments").and_then(|f| f.as_array()) {
        for a in atts {
            it.attachments.push(Attachment {
                id: field_str(a, "id").unwrap_or_default(),
                file_name: d.s(a, "fileName"),
                size: field_i64(a, "size").unwrap_or(0).max(0) as u64,
                size_name: field_str(a, "sizeName").unwrap_or_default(),
                key: field_str(a, "key").unwrap_or_default(),
            });
        }
    }
    it.broken = d.broken;
    it
}

pub fn decrypt_send(raw: &Value, user: &SymKey) -> Send {
    let mut s = Send::default();
    s.id = field_str(raw, "id").unwrap_or_default();
    s.access_id = field_str(raw, "accessId").unwrap_or_default();
    s.kind = field_i64(raw, "type").unwrap_or(0) as u8;
    s.max_access = field_i64(raw, "maxAccessCount");
    s.access_count = field_i64(raw, "accessCount").unwrap_or(0);
    s.has_password = field_str(raw, "password").is_some_and(|p| !p.is_empty());
    s.disabled = field(raw, "disabled").and_then(|v| v.as_bool()).unwrap_or(false);
    s.hide_email = field(raw, "hideEmail").and_then(|v| v.as_bool()).unwrap_or(false);
    s.revision = field_str(raw, "revisionDate").unwrap_or_default();
    s.expiration = field_str(raw, "expirationDate");
    s.deletion = field_str(raw, "deletionDate").unwrap_or_default();
    let secret = field_str(raw, "key").and_then(|k| EncString::parse(&k).ok()).and_then(|e| e.decrypt_bytes(user).ok());
    let Some(secret) = secret else {
        s.broken = true;
        return s;
    };
    let key = SymKey::shareable(&secret, "send", Some("send"));
    s.secret = secret.to_vec();
    let mut d = Dec { key: &key, broken: false };
    s.name = d.s(raw, "name");
    s.notes = d.s(raw, "notes");
    if let Some(t) = field(raw, "text") {
        s.text = d.s(t, "text");
        s.hidden = field(t, "hidden").and_then(|v| v.as_bool()).unwrap_or(false);
    }
    if let Some(f) = field(raw, "file") {
        s.file_name = d.s(f, "fileName");
        s.file_size = field_str(f, "sizeName").unwrap_or_default();
    }
    s.broken = d.broken;
    s
}

// ---------------------------------------------------------------------------------------- encrypting

fn e(s: &str, key: &SymKey) -> Value {
    if s.is_empty() { Value::Null } else { Value::String(crypto::enc(s, key)) }
}

/// The request body for creating or updating `item` (CipherRequestModel). `org_key` is the key of the
/// organisation it goes to (None: the user's own vault).
pub fn encrypt_item(item: &Item, keys: &Keys) -> Result<Value, CryptoError> {
    let raw = &item.raw;
    let org = item.org_id.as_deref().filter(|o| !o.is_empty());
    let base = keys.for_org(org).ok_or(CryptoError::WrongKey)?;
    // Keep the item's own key while it stays where it is.
    let same_owner = field_str(raw, "organizationId").as_deref() == org;
    let (key, item_key_enc) = match field_str(raw, "key").filter(|_| same_owner) {
        Some(k) => (SymKey::from_bytes(&EncString::parse(&k)?.decrypt_bytes(base)?)?, Value::String(k)),
        None => (base.clone(), Value::Null),
    };
    let k = &key;
    let mut o = Map::new();
    o.insert("type".into(), json!(item.kind));
    o.insert("folderId".into(), item.folder_id.clone().filter(|f| !f.is_empty()).map(Value::String).unwrap_or(Value::Null));
    o.insert("organizationId".into(), org.map(|s| Value::String(s.into())).unwrap_or(Value::Null));
    o.insert("key".into(), item_key_enc);
    o.insert("name".into(), Value::String(crypto::enc(&item.name, k)));
    o.insert("notes".into(), e(&item.notes, k));
    o.insert("favorite".into(), json!(item.favorite));
    o.insert("reprompt".into(), json!(if item.reprompt { 1 } else { 0 }));
    let tk = type_key(item.kind);
    let old_type = field(raw, tk).cloned().unwrap_or(Value::Object(Map::new()));
    let typed = match item.kind {
        LOGIN => {
            let l = &item.login;
            let mut t = Map::new();
            t.insert("username".into(), e(&l.username, k));
            t.insert("password".into(), e(&l.password, k));
            t.insert("totp".into(), e(&l.totp, k));
            t.insert("passwordRevisionDate".into(), if l.password_revision.is_empty() { Value::Null } else { Value::String(l.password_revision.clone()) });
            let uris: Vec<Value> = l
                .uris
                .iter()
                .filter(|u| !u.uri.trim().is_empty())
                .map(|u| json!({ "uri": crypto::enc(u.uri.trim(), k), "uriChecksum": crypto::enc(&crypto::uri_checksum(u.uri.trim()), k), "match": u.match_type }))
                .collect();
            t.insert("uris".into(), if uris.is_empty() { Value::Null } else { Value::Array(uris) });
            // Passkeys and anything newer stay as they were.
            for keep in ["fido2Credentials", "autofillOnPageLoad"] {
                if let Some(v) = field(&old_type, keep) {
                    t.insert(keep.into(), v.clone());
                }
            }
            Value::Object(t)
        }
        NOTE => json!({ "type": 0 }),
        CARD => {
            let c = &item.card;
            json!({ "cardholderName": e(&c.cardholder_name, k), "brand": e(&c.brand, k), "number": e(&c.number, k), "expMonth": e(&c.exp_month, k), "expYear": e(&c.exp_year, k), "code": e(&c.code, k) })
        }
        IDENTITY => {
            let mut t = Map::new();
            for f in IDENTITY_FIELDS {
                t.insert(f.into(), e(item.identity.get(f), k));
            }
            Value::Object(t)
        }
        SSH_KEY => json!({ "privateKey": e(&item.ssh.private_key, k), "publicKey": e(&item.ssh.public_key, k), "keyFingerprint": e(&item.ssh.fingerprint, k) }),
        _ => {
            let mut t = old_type.as_object().cloned().unwrap_or_default();
            for x in &item.extra {
                let was_encrypted = t.get(&x.key).and_then(|v| v.as_str()).is_some_and(|s| s.contains('|'));
                t.insert(x.key.clone(), if was_encrypted || !x.value.is_empty() { e(&x.value, k) } else { Value::Null });
            }
            Value::Object(t)
        }
    };
    if !tk.is_empty() {
        o.insert(tk.into(), typed);
    }
    let fields: Vec<Value> = item.fields.iter().map(|f| json!({ "type": f.kind, "name": e(&f.name, k), "value": e(&f.value, k), "linkedId": f.linked_id })).collect();
    o.insert("fields".into(), if fields.is_empty() { Value::Null } else { Value::Array(fields) });
    let hist: Vec<Value> = item.history.iter().take(5).map(|h| json!({ "password": crypto::enc(&h.password, k), "lastUsedDate": h.last_used })).collect();
    o.insert("passwordHistory".into(), if hist.is_empty() { Value::Null } else { Value::Array(hist) });
    if let Some(rev) = field_str(raw, "revisionDate") {
        o.insert("lastKnownRevisionDate".into(), Value::String(rev));
    }
    Ok(Value::Object(o))
}

/// Before saving an edited login: an old password (or hidden field) that changed goes into the
/// password history, newest first, at most 5 (as the official clients do).
pub fn record_history(old: &Item, new: &mut Item, now_iso: &str) {
    if old.kind == LOGIN && new.kind == LOGIN && !old.login.password.is_empty() && old.login.password != new.login.password {
        new.history.insert(0, HistoryEntry { password: old.login.password.clone(), last_used: now_iso.into() });
        new.login.password_revision = now_iso.into();
    } else if new.kind == LOGIN && old.login.password.is_empty() && !new.login.password.is_empty() && old.id.is_empty() {
        new.login.password_revision.clear();
    }
    for of in old.fields.iter().filter(|f| f.kind == 1 && !f.name.is_empty() && !f.value.is_empty()) {
        let still = new.fields.iter().find(|f| f.kind == 1 && f.name == of.name);
        if still.is_none_or(|f| f.value != of.value) {
            new.history.insert(0, HistoryEntry { password: format!("{}: {}", of.name, of.value), last_used: now_iso.into() });
        }
    }
    new.history.truncate(5);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys { user: SymKey::generate(), orgs: HashMap::new() }
    }

    #[test]
    fn item_roundtrip_keeps_unknown_parts() {
        let ks = keys();
        let mut it = Item::new(LOGIN);
        it.name = "Example".into();
        it.login.username = "alex".into();
        it.login.password = "s3cret".into();
        it.login.totp = "JBSWY3DPEHPK3PXP".into();
        it.login.uris.push(Uri { uri: "https://example.org/login".into(), match_type: Some(1) });
        it.fields.push(Field { name: "PIN".into(), value: "1234".into(), kind: 1, linked_id: None });
        let mut body = encrypt_item(&it, &ks).unwrap();
        // The server answers with the item; pretend it also has a passkey and an id.
        body["id"] = json!("00000000-0000-0000-0000-000000000001");
        body["login"]["fido2Credentials"] = json!([{"credentialId": "2.x|y|z"}]);
        body["revisionDate"] = json!("2026-12-14T10:00:00.000Z");
        let back = decrypt_item(&body, &ks);
        assert!(!back.broken);
        assert_eq!(back.name, "Example");
        assert_eq!(back.login.password, "s3cret");
        assert_eq!(back.login.uris[0].uri, "https://example.org/login");
        assert_eq!(back.login.uris[0].match_type, Some(1));
        assert_eq!(back.fields[0].value, "1234");
        assert_eq!(back.login.passkeys, 1);
        let mut edited = back.clone();
        edited.login.password = "n3w".into();
        record_history(&back, &mut edited, "2026-12-14T11:00:00.000Z");
        let again = encrypt_item(&edited, &ks).unwrap();
        assert_eq!(again["login"]["fido2Credentials"], body["login"]["fido2Credentials"]);
        assert_eq!(again["lastKnownRevisionDate"], json!("2026-12-14T10:00:00.000Z"));
        let after = decrypt_item(&again, &ks);
        assert_eq!(after.history[0].password, "s3cret");
        assert_eq!(after.login.password, "n3w");
    }

    #[test]
    fn item_key_is_used_and_kept() {
        let ks = keys();
        let ik = SymKey::generate();
        let wrapped = EncString::encrypt(&ik.to_bytes(), &ks.user).to_string();
        let raw = json!({ "id": "a", "type": 2, "key": wrapped, "name": crypto::enc("Note", &ik), "notes": crypto::enc("text", &ik), "secureNote": {"type": 0} });
        let it = decrypt_item(&raw, &ks);
        assert_eq!(it.notes, "text");
        let body = encrypt_item(&it, &ks).unwrap();
        assert_eq!(body["key"], raw["key"]);
        assert_eq!(crypto::dec(body["name"].as_str().unwrap(), &ik).unwrap(), "Note");
    }

    #[test]
    fn wrong_key_marks_broken() {
        let ks = keys();
        let raw = json!({ "id": "a", "type": 2, "name": crypto::enc("x", &SymKey::generate()) });
        assert!(decrypt_item(&raw, &ks).broken);
    }
}

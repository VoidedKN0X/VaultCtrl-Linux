// SPDX-License-Identifier: GPL-3.0-only
//! Changes whose answer gets lost, against a made-up server on this computer that keeps a small vault.

use super::*;
use std::io::{Read, Write};

/// What happens to the next request that changes something (GETs always work, unless `down`).
#[derive(Clone, Copy, PartialEq)]
enum Next {
    /// The server doesn't know this login.
    Unknown,
    Fine,
    /// Done, but the answer never comes.
    DoneSilent,
    /// The connection breaks before the server does anything.
    NotDone,
    /// Done, and a proxy answers 502.
    Done502,
    /// A proxy's sign-in page instead of the server.
    Page,
    /// Done, but the answer is "200" with nothing, or with JSON that names nothing.
    DoneEmpty,
    DoneOdd,
}

struct Server {
    vault: Mutex<Value>,
    plan: Mutex<std::collections::VecDeque<Next>>,
    /// Syncs fail.
    down: std::sync::atomic::AtomicBool,
    log: Mutex<Vec<String>>,
    ids: std::sync::atomic::AtomicU32,
}

impl Server {
    fn list(&self, l: &str) -> Vec<Value> {
        self.vault.lock().unwrap()[l].as_array().cloned().unwrap_or_default()
    }

    fn change(&self, method: &str, path: &str, body: &Value) -> Value {
        let mut v = self.vault.lock().unwrap();
        let parts: Vec<&str> = path.trim_start_matches("/api/").split('/').collect();
        let list = parts[0].to_string();
        let new_id = || format!("id-{}", self.ids.fetch_add(1, std::sync::atomic::Ordering::SeqCst));
        // (A new login: none of its lists.)
        let Some(rows) = v[&list].as_array_mut() else { return Value::Null };
        let at = |rows: &Vec<Value>, id: &str| rows.iter().position(|c| c["id"] == id);
        match (method, &parts[1..]) {
            ("POST", []) => {
                let mut b = body.clone();
                b["id"] = json!(new_id());
                b["accessId"] = json!("acc");
                rows.push(b.clone());
                b
            }
            ("POST", ["file", "v2"]) => {
                let mut b = body.clone();
                let id = new_id();
                b["id"] = json!(id);
                rows.push(b.clone());
                json!({ "url": format!("/sends/{id}/file/f"), "fileUploadType": 0, "sendResponse": b })
            }
            ("POST", [id, "attachment", "v2"]) => {
                let i = at(rows, id).unwrap();
                let a = new_id();
                if !rows[i]["attachments"].is_array() {
                    rows[i]["attachments"] = json!([]);
                }
                rows[i]["attachments"].as_array_mut().unwrap().push(json!({ "id": a, "fileName": body["fileName"] }));
                json!({ "attachmentId": a, "url": "", "fileUploadType": 0, "cipherResponse": rows[i] })
            }
            ("POST", _) => Value::Null,
            ("PUT", [id]) => {
                let i = at(rows, id).unwrap();
                let mut b = body.clone();
                b["id"] = json!(id);
                rows[i] = b.clone();
                b
            }
            ("PUT", [id, "delete"]) => {
                let i = at(rows, id).unwrap();
                rows[i]["deletedDate"] = json!("2026-12-25T00:00:00Z");
                Value::Null
            }
            ("PUT", [id, "collections_v2"]) => {
                let i = at(rows, id).unwrap();
                rows[i]["collectionIds"] = body["collectionIds"].clone();
                if body["collectionIds"] == json!([]) {
                    rows.remove(i);
                    return json!({ "unavailable": true });
                }
                // (No item in the answer for "odd".)
                if body["collectionIds"] == json!(["odd"]) { json!({}) } else { json!({ "unavailable": false, "cipher": rows[i] }) }
            }
            ("DELETE", [id]) => {
                rows.retain(|c| c["id"] != *id);
                Value::Null
            }
            ("DELETE", [id, "attachment", a]) => {
                let i = at(rows, id).unwrap();
                rows[i]["attachments"].as_array_mut().unwrap().retain(|x| x["id"] != *a);
                Value::Null
            }
            x => panic!("unexpected {x:?}"),
        }
    }

    fn serve(&self, mut c: std::net::TcpStream) {
        let mut buf = vec![];
        let mut part = [0u8; 65536];
        let (head, body) = loop {
            let n = c.read(&mut part).unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&part[..n]);
            let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
            let head = String::from_utf8_lossy(&buf[..i]).to_string();
            let len: usize = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length: ").and_then(|x| x.parse().ok())).unwrap_or(0);
            if buf.len() >= i + 4 + len {
                break (head, buf[i + 4..i + 4 + len].to_vec());
            }
        };
        let mut words = head.split_whitespace();
        let (method, path) = (words.next().unwrap(), words.next().unwrap());
        let mut say = |status: &str, body: &str| {
            let _ = write!(c, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        };
        if method == "GET" {
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            let v = self.vault.lock().unwrap().clone();
            return match path.strip_prefix("/api/ciphers/") {
                Some(id) => say("200 OK", &v["ciphers"].as_array().unwrap().iter().find(|c| c["id"] == id).cloned().unwrap_or_default().to_string()),
                None => say("200 OK", &v.to_string()),
            };
        }
        self.log.lock().unwrap().push(format!("{method} {path}"));
        let next = self.plan.lock().unwrap().pop_front().unwrap_or(Next::Fine);
        let answer = if matches!(next, Next::Fine | Next::DoneSilent | Next::Done502 | Next::DoneEmpty | Next::DoneOdd) { self.change(method, path, &serde_json::from_slice(&body).unwrap_or(Value::Null)) } else { Value::Null };
        match next {
            Next::Fine => say("200 OK", &if answer.is_null() { String::new() } else { answer.to_string() }),
            Next::Done502 => say("502 Bad Gateway", "<html>"),
            Next::Unknown => say("400 Bad Request", "{\"error\":\"invalid_grant\"}"),
            Next::Page => say("200 OK", "<!DOCTYPE html>Sign in"),
            Next::DoneEmpty => say("200 OK", ""),
            Next::DoneOdd => say("200 OK", "{\"ok\":true}"),
            Next::DoneSilent | Next::NotDone => {}
        }
    }
}

struct NoStore;
impl Store for NoStore {
    fn save_account(&self, _: &Account) {}
    fn save_tokens(&self, _: &Tokens) {}
    fn save_cache(&self, _: &Value) -> bool {
        true
    }
    fn has_cache(&self) -> bool {
        true
    }
    fn load_copy(&self) -> SavedCopy {
        SavedCopy::None
    }
    fn save_copy(&self, _: &VaultCopy) -> bool {
        true
    }
    fn drop_copy(&self) -> bool {
        true
    }
}

fn start(plan: &[Next]) -> (Arc<Server>, Session) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = format!("http://{}", l.local_addr().unwrap());
    let sv = Arc::new(Server {
        vault: Mutex::new(json!({ "profile": { "id": "u" }, "ciphers": [], "folders": [], "sends": [], "collections": [] })),
        plan: Mutex::new(plan.iter().copied().collect()),
        down: Default::default(),
        log: Default::default(),
        ids: Default::default(),
    });
    let sv2 = sv.clone();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            sv2.serve(c);
        }
    });
    let account = Account { region: "self".into(), base: at.clone(), urls: Urls::new("self", &at).unwrap(), ..Default::default() };
    let tokens = Tokens { access: "made-up".into(), refresh: "made-up".into(), expires: api::now() + 3600 };
    let s = Session::resume(account, tokens, json!({}), Arc::new(NoStore), "test");
    s.set_user_key(SymKey::generate());
    (sv, s)
}

fn login(name: &str, user: &str, password: &str) -> Item {
    let mut i = Item::default();
    (i.kind, i.name) = (model::LOGIN, name.into());
    i.login.username = user.into();
    i.login.password = password.into();
    i
}

fn text_send(name: &str) -> model::Send {
    let mut s = model::Send::default();
    (s.name, s.text, s.deletion) = (name.into(), "hello".into(), "2027-01-01T00:00:00Z".into());
    s
}

fn changes(s: &Server) -> usize {
    s.log.lock().unwrap().len()
}

fn offline(s: &Server, on: bool) {
    s.down.store(on, std::sync::atomic::Ordering::SeqCst);
}

#[tokio::test]
async fn a_lost_answer_is_looked_up() {
    for next in [Next::DoneSilent, Next::Done502, Next::DoneEmpty, Next::DoneOdd] {
        let (sv, s) = start(&[next]);
        let saved = s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.unwrap();
        assert_eq!((saved.name.as_str(), saved.id.is_empty()), ("Shop", false));
        assert_eq!((sv.list("ciphers").len(), changes(&sv)), (1, 1));
    }
}

#[tokio::test]
async fn not_done_is_said_and_can_be_done_again() {
    let (sv, s) = start(&[Next::NotDone]);
    let e = s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.err().unwrap();
    assert_eq!(e.to_string(), "the server didn't get it. Try again");
    s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.unwrap();
    assert_eq!(sv.list("ciphers").len(), 1);
}

fn note(name: &str, text: &str) -> Item {
    let mut i = Item::default();
    (i.kind, i.name, i.notes) = (model::NOTE, name.into(), text.into());
    i
}

fn notes(s: &Session) -> Vec<String> {
    let mut v: Vec<String> = s.vault().unwrap().items.iter().map(|i| i.notes.clone()).collect();
    v.sort();
    v
}

#[tokio::test]
async fn the_same_page_again_makes_no_second() {
    let (sv, s) = start(&[Next::DoneSilent]);
    let page = Draft::default();
    offline(&sv, true);
    assert!(s.save_item(&login("Shop", "me", "one"), &[], &page).await.err().unwrap().is::<Unsure>());
    // Still no server: nothing is sent blindly.
    assert!(s.save_item(&login("Shop", "me", "two"), &[], &page).await.is_err());
    assert_eq!(changes(&sv), 1);
    offline(&sv, false);
    // What was typed since goes into the item that was made, another name included.
    let saved = s.save_item(&login("My shop", "you", "two"), &[], &page).await.unwrap();
    assert_eq!((sv.list("ciphers").len(), saved.name.as_str(), saved.login.password.as_str()), (1, "My shop", "two"));
}

/// Two notes that look alike: the first one's answer was lost and found again, the second is another page.
#[tokio::test]
async fn another_page_with_the_same_name_is_another_item() {
    for next in [Next::DoneSilent, Next::DoneEmpty] {
        let (sv, s) = start(&[next]);
        s.save_item(&note("Wi-Fi", "home"), &[], &Draft::default()).await.unwrap();
        s.save_item(&note("Wi-Fi", "office"), &[], &Draft::default()).await.unwrap();
        assert_eq!((sv.list("ciphers").len(), notes(&s)), (2, vec!["home".to_string(), "office".to_string()]));
    }
    // Even on one and the same page: found means done.
    let (sv, s) = start(&[Next::DoneSilent]);
    let page = Draft::default();
    s.save_item(&note("Wi-Fi", "home"), &[], &page).await.unwrap();
    s.save_item(&note("Wi-Fi", "office"), &[], &page).await.unwrap();
    assert_eq!((sv.list("ciphers").len(), notes(&s)), (2, vec!["home".to_string(), "office".to_string()]));
}

#[tokio::test]
async fn left_while_unsure_then_a_new_page() {
    let (sv, s) = start(&[Next::DoneSilent, Next::DoneSilent]);
    offline(&sv, true);
    assert!(s.save_item(&note("Wi-Fi", "home"), &[], &Draft::default()).await.is_err());
    assert!(s.save_send(&text_send("Note"), None, None, &Draft::default()).await.is_err());
    offline(&sv, false);
    s.save_item(&note("Wi-Fi", "office"), &[], &Draft::default()).await.unwrap();
    s.save_send(&text_send("Note"), None, None, &Draft::default()).await.unwrap();
    s.sync().await.unwrap();
    assert_eq!((notes(&s), sv.list("sends").len()), (vec!["home".to_string(), "office".to_string()], 2));
}

/// Deleted in between (here or elsewhere): saving the page again makes it anew, not in the trash.
#[tokio::test]
async fn in_the_trash_by_now() {
    let (sv, s) = start(&[Next::DoneSilent]);
    let page = Draft::default();
    offline(&sv, true);
    assert!(s.save_item(&note("Wi-Fi", "home"), &[], &page).await.is_err());
    offline(&sv, false);
    s.sync().await.unwrap();
    let id = s.vault().unwrap().items[0].id.clone();
    s.trash(&id).await.unwrap();
    assert_ne!(s.save_item(&note("Wi-Fi", "home"), &[], &page).await.unwrap().id, id);
    assert_eq!(sv.list("ciphers").len(), 2);
}

#[tokio::test]
async fn edits_and_deletes() {
    let (sv, s) = start(&[Next::Fine, Next::DoneSilent, Next::NotDone, Next::DoneSilent, Next::Page, Next::DoneSilent, Next::NotDone]);
    let mut i = s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.unwrap();
    i.login.password = "two".into();
    assert_eq!(s.save_item(&i, &[], &Draft::default()).await.unwrap().login.password, "two");
    assert!(s.trash(&i.id).await.is_err());
    assert!(s.vault().unwrap().items[0].deleted.is_none());
    s.trash(&i.id).await.unwrap();
    assert!(s.vault().unwrap().items[0].deleted.is_some());
    // A sign-in page: not deleted, here or there.
    assert!(s.delete_forever(&i.id).await.is_err());
    assert_eq!((s.vault().unwrap().items.len(), sv.list("ciphers").len()), (1, 1));
    s.delete_forever(&i.id).await.unwrap();
    assert_eq!((s.vault().unwrap().items.len(), sv.list("ciphers").len()), (0, 0));
}

/// What isn't a whole vault never goes over the saved one.
#[tokio::test]
async fn a_strange_sync_keeps_the_vault() {
    let (sv, s) = start(&[Next::Fine]);
    s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.unwrap();
    let good = sv.vault.lock().unwrap().clone();
    for odd in [json!({}), json!([]), Value::Null, json!({ "profile": good["profile"] }), json!({ "ciphers": good["ciphers"] }), json!({ "profile": {}, "ciphers": null }), json!({ "message": "Sign in" })] {
        *sv.vault.lock().unwrap() = odd.clone();
        assert!(s.sync().await.is_err(), "{odd}");
        assert_eq!(s.vault().unwrap().items.len(), 1);
    }
    *sv.vault.lock().unwrap() = good;
    s.sync().await.unwrap();
    assert_eq!(s.vault().unwrap().items.len(), 1);
}

#[tokio::test]
async fn collections() {
    let (sv, s) = start(&[Next::Fine, Next::Fine, Next::Fine, Next::NotDone, Next::DoneSilent]);
    let i = s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.unwrap();
    let of = |s: &Session| s.vault().unwrap().items.iter().map(|i| i.collection_ids.clone()).collect::<Vec<_>>();
    s.set_collections(&i.id, &["a".into()]).await.unwrap();
    assert_eq!(of(&s), [["a"]]);
    // An answer that names no item is looked up, and the item stays.
    s.set_collections(&i.id, &["odd".into()]).await.unwrap();
    assert_eq!(of(&s), [["odd"]]);
    assert!(s.set_collections(&i.id, &["b".into()]).await.is_err());
    assert_eq!(of(&s), [["odd"]]);
    // Out of all of them, without an answer: gone here as well.
    s.set_collections(&i.id, &[]).await.unwrap();
    assert_eq!((s.vault().unwrap().items.len(), sv.list("ciphers").len()), (0, 0));
}

#[tokio::test]
async fn folders_and_sends() {
    let (sv, s) = start(&[Next::DoneSilent, Next::DoneSilent, Next::DoneSilent, Next::NotDone]);
    s.save_folder(None, "Bills").await.unwrap();
    assert_eq!((sv.list("folders").len(), s.vault().unwrap().folders.len()), (1, 1));
    // Unknown, then saved again: still one, and its link opens it.
    let page = Draft::default();
    offline(&sv, true);
    assert!(s.save_send(&text_send("Note"), None, None, &page).await.is_err());
    offline(&sv, false);
    let mut again = text_send("Note");
    again.text = "hello again".into();
    let made = s.save_send(&again, None, None, &page).await.unwrap();
    assert_eq!((sv.list("sends").len(), made.text.as_str(), made.secret.len()), (1, "hello again", 16));
    let e = s.delete_send(&made.id).await.err().unwrap().to_string();
    assert_eq!((e.as_str(), sv.list("sends").len(), s.vault().unwrap().sends.len()), ("the server didn't get it. Try again", 1, 1));
}

#[tokio::test]
async fn a_file_that_did_not_arrive_leaves_nothing_behind() {
    for plan in [vec![Next::DoneSilent], vec![Next::Fine, Next::NotDone], vec![Next::Fine, Next::Page]] {
        let (sv, s) = start(&plan);
        let mut f = text_send("File");
        f.kind = 1;
        assert!(s.save_send(&f, Some(("a.txt".into(), vec![1; 100])), None, &Draft::default()).await.is_err());
        assert!(sv.list("sends").is_empty());
        s.save_send(&f, Some(("a.txt".into(), vec![1; 100])), None, &Draft::default()).await.unwrap();
        assert_eq!(sv.list("sends").len(), 1);

        let mut all = vec![Next::Fine];
        all.extend(&plan);
        let (sv, s) = start(&all);
        let i = s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.unwrap();
        assert!(s.upload_attachment(&i.id, "a.txt", vec![1; 100]).await.is_err());
        assert_eq!(sv.list("ciphers")[0]["attachments"].as_array().unwrap().len(), 0);
        s.upload_attachment(&i.id, "a.txt", vec![1; 100]).await.unwrap();
        assert_eq!(sv.list("ciphers")[0]["attachments"].as_array().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn no_connection_at_all_is_not_unsure() {
    let (_sv, mut s) = start(&[]);
    // A port where nothing listens.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let api = Api::new(Urls::new("self", &format!("http://{free}")).unwrap(), "t", "t");
    api.set_tokens(Tokens { access: "made-up".into(), refresh: "made-up".into(), expires: api::now() + 3600 });
    s.api = Arc::new(api);
    let page = Draft::default();
    let e = s.save_item(&login("Shop", "me", "one"), &[], &page).await.err().unwrap();
    assert!(!e.is::<Unsure>());
    assert!(page.names().is_empty());
}

#[test]
fn a_password_that_cannot_be_checked_is_not_a_wrong_one() {
    let user = SymKey::from_bytes(&[7u8; 64]).unwrap();
    let kdf = Kdf::Pbkdf2 { iterations: 5000 };
    let mk = kdf.derive(b"correct horse", b"alex@example.com").unwrap();
    let account = |kdf, protected_key| Account { email: "alex@example.com".into(), salt: None, kdf: Some(kdf), protected_key, ..Default::default() };
    let open = |a| Session::resume(a, Tokens::default(), json!({}), Arc::new(NoStore), "test");
    let s = open(account(kdf.clone(), crypto::protect_user_key(&mk, &user)));
    assert!(s.is_password("correct horse").unwrap());
    assert!(!s.is_password("battery staple").unwrap());
    // The key is missing, or the server's setting can't be used.
    assert!(open(account(kdf, String::new())).is_password("correct horse").is_err());
    let odd = Kdf::Argon2id { iterations: 3, memory: 0, parallelism: 4 };
    assert!(open(account(odd, crypto::protect_user_key(&mk, &user))).is_password("correct horse").is_err());
}

#[derive(Default)]
struct Disk {
    cache: Mutex<Value>,
    copy: Mutex<Option<VaultCopy>>,
    copy_full: std::sync::atomic::AtomicBool,
    cache_full: std::sync::atomic::AtomicBool,
}
impl Store for Disk {
    fn save_account(&self, _: &Account) {}
    fn save_tokens(&self, _: &Tokens) {}
    fn save_cache(&self, v: &Value) -> bool {
        let ok = !self.cache_full.load(std::sync::atomic::Ordering::SeqCst);
        if ok {
            *self.cache.lock().unwrap() = v.clone();
        }
        ok
    }
    fn has_cache(&self) -> bool {
        !self.cache.lock().unwrap().is_null()
    }
    fn load_copy(&self) -> SavedCopy {
        self.copy.lock().unwrap().clone().map_or(SavedCopy::None, |c| SavedCopy::Here(Box::new(c)))
    }
    fn save_copy(&self, c: &VaultCopy) -> bool {
        let ok = !self.copy_full.load(std::sync::atomic::Ordering::SeqCst);
        if ok {
            *self.copy.lock().unwrap() = Some(c.clone());
        }
        ok
    }
    fn drop_copy(&self) -> bool {
        *self.copy.lock().unwrap() = None;
        true
    }
}

/// An account with a real key; the same key and password open what it made.
fn owner(disk: &Arc<Disk>, password: &str, key: u8) -> Session {
    let user = SymKey::from_bytes(&[key; 64]).unwrap();
    let kdf = Kdf::Pbkdf2 { iterations: 5000 };
    let mk = kdf.derive(password.as_bytes(), b"alex@example.com").unwrap();
    let a = Account { email: "alex@example.com".into(), user_id: "u".into(), kdf: Some(kdf), protected_key: crypto::protect_user_key(&mk, &user), last_sync: 5, ..Default::default() };
    let s = Session::resume(a, Tokens::default(), disk.cache.lock().unwrap().clone(), disk.clone(), "test");
    s.set_user_key(user);
    s
}

fn vault_with(s: &Session, items: &[(&str, &str)]) -> Value {
    let k = s.user_key().unwrap();
    let items: Vec<Value> = items.iter().map(|(id, date)| json!({ "id": id, "type": 1, "name": crypto::enc(id, &k), "login": {}, "revisionDate": date })).collect();
    json!({ "profile": { "id": "u" }, "ciphers": items, "folders": [{ "id": "f", "name": crypto::enc("Work", &k) }], "collections": [], "sends": [] })
}

#[test]
fn an_empty_vault_from_the_server_never_costs_the_copy() {
    use std::sync::atomic::Ordering::SeqCst;
    let disk = Arc::new(Disk::default());
    let s = owner(&disk, "correct horse", 7);
    let day = "2026-12-20T10:00:00Z";
    let full = vault_with(&s, &[("one", day), ("two", day)]);
    let none = vault_with(&s, &[]);
    let names = |v: Vault| v.items.iter().map(|i| i.name.clone()).collect::<Vec<_>>();
    // An account's first sync, or one that stays empty, puts nothing aside; another account's vault is refused.
    s.apply_sync(none.clone()).unwrap();
    s.apply_sync(full.clone()).unwrap();
    assert!(disk.copy.lock().unwrap().is_none());
    let mut other = full.clone();
    other["profile"]["id"] = json!("someone");
    assert!(s.apply_sync(other).err().unwrap().is::<api::Refused>());
    // No room for the copy: nothing changes.
    disk.copy_full.store(true, SeqCst);
    assert!(s.apply_sync(none.clone()).is_err());
    assert_eq!((disk.cache.lock().unwrap().clone(), s.vault().unwrap().items.len()), (full.clone(), 2));
    disk.copy_full.store(false, SeqCst);
    s.apply_sync(none.clone()).unwrap();
    assert!(s.vault().unwrap().items.is_empty());
    let copy = s.copied_vault(None).unwrap().unwrap();
    assert_eq!((copy.folders[0].name.clone(), names(copy)), ("Work".to_string(), vec!["one".to_string(), "two".to_string()]));
    // Empty again, then one item, also after a restart: it stays. Empty once more: never over the first copy.
    s.apply_sync(none.clone()).unwrap();
    let one = vault_with(&s, &[("new", day)]);
    s.apply_sync(one.clone()).unwrap();
    let s = owner(&disk, "correct horse", 7);
    assert!(s.apply_sync(none.clone()).is_err());
    assert_eq!((disk.cache.lock().unwrap().clone(), names(s.copied_vault(None).unwrap().unwrap()).len()), (one, 2));
    // Everything back: only when that's on the disk.
    disk.cache_full.store(true, SeqCst);
    s.apply_sync(full.clone()).unwrap();
    assert!(disk.copy.lock().unwrap().is_some());
    disk.cache_full.store(false, SeqCst);
    s.apply_sync(full.clone()).unwrap();
    assert!(disk.copy.lock().unwrap().is_none());
    // Cut off right after putting it aside: it goes on.
    *disk.copy.lock().unwrap() = Some(VaultCopy { account: s.account(), vault: full });
    s.apply_sync(none).unwrap();
    assert!(s.vault().unwrap().items.is_empty() && disk.copy.lock().unwrap().is_some());
}

#[test]
fn the_copy_opens_with_the_master_password_of_then() {
    let disk = Arc::new(Disk::default());
    let s = owner(&disk, "correct horse", 7);
    s.apply_sync(vault_with(&s, &[("one", "2026-12-20T10:00:00Z")])).unwrap();
    s.apply_sync(vault_with(&s, &[])).unwrap();
    let new = owner(&disk, "another password", 9);
    assert!(new.copied_vault(None).unwrap().is_none());
    assert!(new.copied_vault(Some("another password")).unwrap().is_none());
    assert_eq!(new.copied_vault(Some("correct horse")).unwrap().unwrap().items[0].name, "one");
}

#[test]
fn the_copy_only_goes_when_nothing_in_it_can_be_lost() {
    let item = |id: &str, date: &str, deleted: bool, files: usize| json!({ "id": id, "revisionDate": date, "deletedDate": if deleted { json!(date) } else { Value::Null }, "attachments": vec![json!({ "id": "f" }); files] });
    let vault = |l: Vec<Value>| json!({ "ciphers": l });
    let (old, new) = ("2026-12-01T10:00:00.000Z", "2026-12-20T10:00:00.000Z");
    let copy = vault(vec![item("a", new, false, 2), item("b", old, true, 0)]);
    let back = |l| all_back(&copy, &vault(l));
    assert!(back(vec![item("b", old, true, 0), item("a", new, false, 2), item("c", old, false, 0)]));
    assert!(back(vec![item("a", new, false, 3), item("b", new, false, 0)]));
    assert!(!back(vec![item("a", new, false, 2)]));
    // From an older backup, in the trash, without a file, without a date.
    assert!(!back(vec![item("a", old, false, 2), item("b", old, true, 0)]));
    assert!(!back(vec![item("a", new, true, 2), item("b", old, true, 0)]));
    assert!(!back(vec![item("a", new, false, 1), item("b", old, true, 0)]));
    assert!(!back(vec![item("a", "", false, 2), item("b", old, true, 0)]));
}

/// A server that was set up anew: the items on the phone may be the last ones, until a sync works again.
#[tokio::test]
async fn a_login_the_server_does_not_take_is_kept_in_mind() {
    let (sv, s) = start(&[Next::Fine]);
    s.sync().await.unwrap();
    s.save_item(&login("Shop", "me", "one"), &[], &Draft::default()).await.unwrap();
    offline(&sv, true);
    assert!(s.sync().await.is_err());
    assert!(!s.may_be_last());
    offline(&sv, false);
    sv.vault.lock().unwrap()["profile"]["id"] = json!("someone");
    assert!(s.sync().await.is_err());
    assert_eq!((s.may_be_last(), s.vault().unwrap().items.len()), (true, 1));
    sv.vault.lock().unwrap()["profile"]["id"] = json!("u");
    s.sync().await.unwrap();
    assert!(!s.may_be_last());
    // The login has to be renewed: no answer, a proxy's error or page isn't the end of it, "unknown" is.
    s.api.set_tokens(Tokens { access: "made-up".into(), refresh: "made-up".into(), expires: 0 });
    for (next, ended) in [(Next::NotDone, false), (Next::Done502, false), (Next::Page, false), (Next::Unknown, true)] {
        sv.plan.lock().unwrap().push_back(next);
        let e = s.sync().await.err().unwrap();
        assert_eq!((format!("{e:#}").contains("log in again"), s.may_be_last()), (ended, ended), "{e:#}");
    }
    assert_eq!(s.vault().unwrap().items.len(), 1);
}

/// There is an offline copy that couldn't be read: an empty answer doesn't go over it, a vault with items does.
#[test]
fn an_unread_offline_copy_is_not_replaced_by_nothing() {
    let disk = Arc::new(Disk::default());
    let first = owner(&disk, "correct horse", 7);
    let full = vault_with(&first, &[("one", "2026-12-20T10:00:00Z")]);
    first.apply_sync(full.clone()).unwrap();
    // (A start that got nothing from the file.)
    let s = Session::resume(first.account(), Tokens::default(), Value::Null, disk.clone(), "test");
    s.set_user_key(first.user_key().unwrap());
    assert!(s.apply_sync(vault_with(&s, &[])).is_err());
    assert_eq!((disk.cache.lock().unwrap().clone(), disk.copy.lock().unwrap().is_none()), (full.clone(), true));
    s.apply_sync(full).unwrap();
    assert_eq!(s.vault().unwrap().items.len(), 1);
}

/// account.bin as 1.0.16 wrote it: it opens, with everything in it.
#[test]
fn an_account_from_before_the_mark_opens() {
    let old = r#"{"region":"self","base":"https://vault.example.com","urls":{"api":"https://vault.example.com/api","identity":"https://vault.example.com/identity","vault":"https://vault.example.com","icons":"https://vault.example.com/icons","send":"https://vault.example.com/#/send/"},"email":"alex@example.com","name":"Alex","user_id":"u","kdf":{"Argon2id":{"iterations":3,"memory":64,"parallelism":4}},"salt":null,"protected_key":"2.a|b|c","private_key":"2.d|e|f","device_id":"dev","premium":true,"last_sync":1766700000}"#;
    let a: Account = serde_json::from_str(old).unwrap();
    assert!(!a.refused);
    // Nothing else in the file has changed since.
    assert_eq!(serde_json::to_string(&a).unwrap().replace(r#","refused":false"#, ""), old);
}

/// Locking takes the keys away from what starts later, not from what is being saved: that keeps its own hold on them.
#[tokio::test(flavor = "multi_thread")]
async fn locking_while_saving_never_spoils_what_is_saved() {
    let (sv, s) = start(&[]);
    let s = Arc::new(s);
    let key = s.user_key().unwrap();
    let (mut saved, mut refused) = (0, 0);
    for n in 0..200u64 {
        s.set_user_key(key.clone());
        let s2 = s.clone();
        let save = tokio::spawn(async move { s2.save_item(&note(&format!("n{n}"), &"text ".repeat(2000)), &[], &Draft::default()).await.map(|_| ()) });
        let s3 = s.clone();
        let lock = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_micros(n * 7));
            s3.lock();
        });
        let r = save.await.unwrap();
        lock.join().unwrap();
        if r.is_ok() { saved += 1 } else { refused += 1 }
        assert!(!s.unlocked());
    }
    let there = sv.list("ciphers");
    assert!(there.len() >= saved && saved + refused == 200);
    for c in there {
        assert!(crypto::dec(c["name"].as_str().unwrap(), &key).unwrap().starts_with('n'));
        assert_eq!(crypto::dec(c["notes"].as_str().unwrap(), &key).unwrap().len(), 10000);
    }
}

/// A sync that ends while the vault locks doesn't bring the keys back.
#[test]
fn a_sync_never_opens_a_locked_vault() {
    let disk = Arc::new(Disk::default());
    let s = Arc::new(owner(&disk, "one", 1));
    let v = vault_with(&s, &[("a", "2026-12-01T00:00:00Z")]);
    let key = s.user_key().unwrap();
    for n in 0..3000u64 {
        s.set_user_key(key.clone());
        let (s2, v2) = (s.clone(), v.clone());
        let sync = std::thread::spawn(move || s2.apply_sync(v2));
        std::thread::sleep(std::time::Duration::from_micros(n % 100));
        s.lock();
        sync.join().unwrap().unwrap();
        assert!(!s.unlocked(), "open again after sync {n}");
    }
}

/// The account got another key on another device: the old one is dropped, for nobody could open what it would save now.
/// Only a whole private key that this key doesn't fit says so.
#[test]
fn another_account_key_locks_and_a_bad_answer_does_not() {
    let (old, new) = (SymKey::from_bytes(&[1; 64]).unwrap(), SymKey::from_bytes(&[2; 64]).unwrap());
    let with = |s: &Session, pk: Value| {
        let mut v = vault_with(s, &[("a", "2026-12-01T00:00:00Z")]);
        v["profile"]["privateKey"] = pk;
        v
    };
    let start = || {
        let disk = Arc::new(Disk::default());
        let s = owner(&disk, "one", 1);
        s.apply_sync(with(&s, json!(crypto::enc("private", &old)))).unwrap();
        (disk, s)
    };
    // The same key, wrapped anew; none; and what can't be read.
    let whole = crypto::enc("private", &new);
    for pk in [json!(crypto::enc("private", &old)), Value::Null, json!(""), json!("garbage"), json!("2.a|b|c"), json!(&whole[..whole.len() - 9]), json!(7), json!("4.AAAA")] {
        let (_disk, s) = start();
        s.apply_sync(with(&s, pk.clone())).unwrap();
        assert!(s.unlocked() && !s.take_key_changed(), "{pk}");
        assert_eq!(s.vault().unwrap().items[0].name, "a");
    }
    let (disk, s) = start();
    let v = with(&s, json!(whole));
    assert!(s.apply_sync(v.clone()).unwrap_err().is::<api::KeyChanged>());
    assert!(!s.unlocked() && s.take_key_changed() && !s.take_key_changed());
    // What the server sent is kept, and the PIN's or the fingerprint's old key opens nothing.
    assert_eq!(*disk.cache.lock().unwrap(), v);
    assert!(s.unlock_with_key(old.clone()).unwrap_err().is::<api::KeyChanged>());
    assert!(!s.unlocked());
    // The new one does, and the same answer again changes nothing.
    s.unlock_with_key(new).unwrap();
    s.apply_sync(v).unwrap();
    assert!(s.unlocked() && !s.take_key_changed());
}

/// Two syncs, and a save between them: once one of them found another account key, nothing goes out under the old one.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_saved_under_a_key_that_was_replaced() {
    let (sv, s) = start(&[]);
    let old = s.user_key().unwrap();
    let new = SymKey::generate();
    let answer = |pk: &SymKey| {
        let mut v = sv.vault.lock().unwrap().clone();
        v["profile"]["privateKey"] = json!(crypto::enc("private", pk));
        v
    };
    s.apply_sync(answer(&old)).unwrap();
    let (keys, since) = s.keys_since().unwrap();
    assert!(s.same_key(since).is_ok());
    // An ordinary sync and an ordinary lock don't stop what is being saved.
    s.apply_sync(answer(&old)).unwrap();
    s.lock();
    assert!(s.same_key(since).is_ok());
    s.set_user_key(old.clone());
    assert!(s.apply_sync(answer(&new)).unwrap_err().is::<api::KeyChanged>());
    assert!(s.same_key(since).unwrap_err().is::<api::KeyChanged>());
    drop(keys);
    // The whole way: saves of every kind while the answer with the new key comes in.
    *sv.vault.lock().unwrap() = answer(&old);
    let s = Arc::new(s);
    for n in 0..60u64 {
        s.set_user_key(old.clone());
        s.apply_sync(answer(&old)).ok();
        s.set_user_key(old.clone());
        let v = answer(&new);
        let (s2, s3, s4) = (s.clone(), s.clone(), s.clone());
        let a = tokio::spawn(async move { s2.save_item(&note(&format!("n{n}"), &"text ".repeat(4000)), &[], &Draft::default()).await.map(|_| ()) });
        let b = tokio::spawn(async move { s4.save_folder(None, &format!("f{n}")).await });
        let found = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_micros(n * 20));
            s3.apply_sync(v).ok();
        });
        let _ = (a.await.unwrap(), b.await.unwrap());
        found.join().unwrap();
        // Found: from here on nothing arrives any more.
        let there = sv.list("ciphers").len();
        assert!(s.save_item(&note("late", ""), &[], &Draft::default()).await.is_err());
        assert_eq!(sv.list("ciphers").len(), there);
    }
}

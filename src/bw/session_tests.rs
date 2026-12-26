// SPDX-License-Identifier: GPL-3.0-only
//! Changes whose answer gets lost, against a made-up server on this computer that keeps a small vault.

use super::*;
use std::io::{Read, Write};

/// What happens to the next request that changes something (GETs always work, unless `down`).
#[derive(Clone, Copy, PartialEq)]
enum Next {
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
        let rows = v[&list].as_array_mut().unwrap();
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
    fn save_cache(&self, _: &Value) {}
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

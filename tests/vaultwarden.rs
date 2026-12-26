// SPDX-License-Identifier: GPL-3.0-only
//! Protocol tests against a real server (a local Vaultwarden on 127.0.0.1 with a throwaway account),
//! run by scripts/interop-test.sh, which also creates and checks items with the official Bitwarden
//! CLI. Skipped unless VAULTCTRL_IT_SERVER is set:
//!
//!   VAULTCTRL_IT_SERVER=https://127.0.0.1:18431 VAULTCTRL_IT_EMAIL=… VAULTCTRL_IT_PASSWORD=…
//!   VAULTCTRL_IT_PHASE=read|write|edit-cli|argon2  SSL_CERT_FILE=<bundle with the test CA>
//!   cargo test --release --test vaultwarden -- --nocapture

use std::sync::Arc;

use serde_json::Value;
use vaultcore::bw::api::{Login, Tokens};
use vaultcore::bw::model::{self, Item};
use vaultcore::bw::session::{self, Account, Pending, SavedCopy, Session, Store, VaultCopy};
use zeroize::Zeroizing;

struct Mem;
impl Store for Mem {
    fn save_account(&self, _: &Account) {}
    fn save_tokens(&self, _: &Tokens) {}
    fn save_cache(&self, _: &Value) -> bool {
        true
    }
    fn has_cache(&self) -> bool {
        false
    }
    fn load_copy(&self) -> SavedCopy {
        SavedCopy::None
    }
    fn save_copy(&self, _: &VaultCopy) -> bool {
        false
    }
    fn drop_copy(&self) -> bool {
        true
    }
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

async fn login(server: &str, email: &str, password: &str) -> Session {
    let p = Pending::start("self", server, "11111111-2222-4333-8444-555555555555", "VaultCtrl test", email, Zeroizing::new(password.to_string())).await.expect("prelogin");
    let ok = match p.login(None, None).await.expect("token") {
        Login::Ok(ok) => ok,
        Login::TwoFactor { providers, .. } => panic!("two-step login asked: {providers:?}"),
        Login::NewDevice => panic!("new device check"),
    };
    let s = Session::from_login(&p, ok, Arc::new(Mem)).expect("user key");
    s.sync().await.expect("sync");
    s
}

/// Phase "seed": registers a throwaway account (PBKDF2) on a fresh local Vaultwarden, then fills it
/// with items for checking screens (scrolling lists, the blurred tab bar).
async fn register(server: &str, email: &str, password: &str) {
    use vaultcore::bw::crypto;
    let iterations = 600_000;
    let mk = crypto::master_key(password, email, &crypto::Kdf::Pbkdf2 { iterations }).expect("master key");
    // Vaultwarden 1.3x: a verification token first (handed back directly without mail), then finish.
    let c = reqwest::Client::new();
    let r = c.post(format!("{server}/identity/accounts/register/send-verification-email")).json(&serde_json::json!({"email": email, "name": "QA", "receiveMarketingEmails": false})).send().await.expect("verification");
    let status = r.status();
    let token = r.text().await.unwrap_or_default();
    assert!(status.is_success(), "verification: {status} {token}");
    let token = serde_json::from_str::<String>(&token).unwrap_or(token);
    let body = serde_json::json!({
        "email": email, "emailVerificationToken": token, "masterPasswordHint": null,
        "masterPasswordHash": crypto::master_password_hash(&mk, password, 1),
        "userSymmetricKey": crypto::protect_user_key(&mk, &crypto::SymKey::generate()),
        "kdf": 0, "kdfIterations": iterations,
    });
    let r = c.post(format!("{server}/identity/accounts/register/finish")).json(&body).send().await.expect("register");
    assert!(r.status().is_success(), "register: {} {}", r.status(), r.text().await.unwrap_or_default());
    let s = login(server, email, password).await;
    let names = ["GitHub", "Proton Mail", "Bank – Current account", "Fediverse", "Router admin", "Wi-Fi at home", "Steam", "Nextcloud", "Matrix", "Tax office", "Insurance", "Electricity", "Library card", "Gym", "Train tickets", "Café loyalty ☕", "Pharmacy", "School portal", "Domain registrar", "Backup server"];
    for (i, n) in names.iter().enumerate() {
        let mut l = Item::new(if i % 7 == 6 { model::NOTE } else { model::LOGIN });
        l.name = n.to_string();
        l.login.username = format!("alex{i}@example.test");
        l.login.password = format!("Pw-{i}-{}", "x".repeat(i));
        l.favorite = i % 5 == 0;
        s.save_item(&l, &[], &Default::default()).await.expect("seed item");
    }
    println!("seeded {} items", names.len());
}

fn find<'a>(items: &'a [Item], name: &str) -> &'a Item {
    items.iter().find(|i| i.name == name && i.deleted.is_none()).unwrap_or_else(|| panic!("no item {name}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn against_vaultwarden() {
    let Some(server) = env("VAULTCTRL_IT_SERVER") else {
        eprintln!("VAULTCTRL_IT_SERVER not set: skipped");
        return;
    };
    let email = env("VAULTCTRL_IT_EMAIL").expect("email");
    let password = env("VAULTCTRL_IT_PASSWORD").expect("password");
    let phase = env("VAULTCTRL_IT_PHASE").unwrap_or_else(|| "read".into());
    if phase == "seed" {
        register(&server, &email, &password).await;
    }
    let s = login(&server, &email, &password).await;
    let v = s.vault().expect("decrypt");
    println!("account {} kdf {:?}: {} items, {} folders, {} sends, {} orgs, {} collections", v.email, s.account().kdf, v.items.len(), v.folders.len(), v.sends.len(), v.orgs.len(), v.collections.len());
    assert!(v.items.iter().all(|i| !i.broken), "every item decrypts");

    match phase.as_str() {
        // Items made by the official CLI read back correctly.
        "read" => {
            let l = find(&v.items, "CLI Login");
            assert_eq!(l.login.username, "alex.cli");
            assert_eq!(l.login.password, "Cli-Pass-1234!");
            assert_eq!(l.login.totp, "JBSWY3DPEHPK3PXP");
            assert_eq!(l.login.uris.len(), 2);
            assert_eq!(l.login.uris[1].match_type, Some(3));
            assert!(l.favorite);
            assert_eq!(l.notes, "made by bw cli");
            assert_eq!(l.fields.iter().map(|f| (f.name.as_str(), f.value.as_str(), f.kind)).collect::<Vec<_>>(), vec![("Text field", "plain", 0), ("Hidden field", "hush", 1), ("Checkbox", "true", 2)]);
            let folder = v.folders.iter().find(|f| f.name == "CLI Folder").expect("folder");
            assert_eq!(l.folder_id.as_deref(), Some(folder.id.as_str()));
            let c = find(&v.items, "CLI Card");
            assert_eq!((c.card.number.as_str(), c.card.code.as_str(), c.card.exp_year.as_str()), ("4111111111111111", "123", "2030"));
            let id = find(&v.items, "CLI Identity");
            assert_eq!(id.identity.full_name(), "Mx Alex Test");
            assert_eq!(id.identity.postal_code, "9000");
            assert_eq!(find(&v.items, "CLI Note").notes, "Line one\nLine two");
            let k = find(&v.items, "CLI SSH");
            assert!(k.ssh.private_key.contains("OPENSSH PRIVATE KEY"));
            assert_eq!(vaultcore::bw::ssh::public_of(&k.ssh.private_key).map(|p| p.1), Some(k.ssh.fingerprint.clone()));
            let att = l.attachments.first().expect("attachment");
            assert_eq!(att.file_name, "att.txt");
            let bytes = s.download_attachment(&l.id, &att.id).await.expect("download");
            assert_eq!(String::from_utf8_lossy(&bytes), "attachment test ✓ bytes\n");
            let send = v.sends.iter().find(|x| x.name == "CLI Send").expect("send");
            assert_eq!((send.text.as_str(), send.hidden, send.has_password, send.notes.as_str()), ("secret send text", true, true, "cli notes"));
            println!("send link {}", s.send_link(send));
            println!("READ OK");
        }
        // VaultCtrl creates every kind of item; the CLI reads them afterwards.
        "write" => {
            s.save_folder(None, "VC Folder").await.expect("folder");
            let v = s.vault().unwrap();
            let folder = v.folders.iter().find(|f| f.name == "VC Folder").unwrap().id.clone();
            let mut l = Item::new(model::LOGIN);
            l.name = "VC Login".into();
            l.folder_id = Some(folder.clone());
            l.login.username = "alex.vc".into();
            l.login.password = "Vc-Pass-1".into();
            l.login.totp = "otpauth://totp/VC:alex?secret=JBSWY3DPEHPK3PXP&issuer=VC".into();
            l.login.uris.push(model::Uri { uri: "https://vc.example.org".into(), match_type: None });
            l.fields.push(model::Field { name: "VC hidden".into(), value: "vc-hush".into(), kind: 1, linked_id: None });
            l.notes = "made by VaultCtrl ✓".into();
            l.favorite = true;
            let saved = s.save_item(&l, &[], &Default::default()).await.expect("create login");
            let mut edited = saved.clone();
            edited.login.password = "Vc-Pass-2".into();
            model::record_history(&saved, &mut edited, &vaultcore::bw::api::iso_now());
            let edited = s.save_item(&edited, &[], &Default::default()).await.expect("edit login");
            assert_eq!(edited.history.first().map(|h| h.password.as_str()), Some("Vc-Pass-1"));
            let mut c = Item::new(model::CARD);
            c.name = "VC Card".into();
            c.card.cardholder_name = "Alex VC".into();
            c.card.number = "5555555555554444".into();
            c.card.brand = "Mastercard".into();
            c.card.exp_month = "7".into();
            c.card.exp_year = "2031".into();
            c.card.code = "321".into();
            s.save_item(&c, &[], &Default::default()).await.expect("card");
            let mut i = Item::new(model::IDENTITY);
            i.name = "VC Identity".into();
            i.identity.first_name = "Alex".into();
            i.identity.last_name = "Vc".into();
            i.identity.email = "alex.vc@example.test".into();
            s.save_item(&i, &[], &Default::default()).await.expect("identity");
            let mut n = Item::new(model::NOTE);
            n.name = "VC Note".into();
            n.notes = "note body\nsecond line".into();
            s.save_item(&n, &[], &Default::default()).await.expect("note");
            let (pk, public, fp) = vaultcore::bw::ssh::generate_ed25519();
            let mut k = Item::new(model::SSH_KEY);
            k.name = "VC SSH".into();
            k.ssh.private_key = pk.to_string();
            k.ssh.public_key = public;
            k.ssh.fingerprint = fp;
            s.save_item(&k, &[], &Default::default()).await.expect("ssh");
            s.upload_attachment(&edited.id, "vc-attachment.txt", b"uploaded by VaultCtrl".to_vec()).await.expect("upload");
            let back = s.download_attachment(&edited.id, &s.vault().unwrap().items.iter().find(|x| x.id == edited.id).unwrap().attachments[0].id).await.expect("download own");
            assert_eq!(&back[..], b"uploaded by VaultCtrl");
            // Trash, restore, and one deleted for good.
            let mut t = Item::new(model::NOTE);
            t.name = "VC Trash".into();
            let t = s.save_item(&t, &[], &Default::default()).await.unwrap();
            s.trash(&t.id).await.expect("trash");
            s.sync().await.unwrap();
            assert!(s.vault().unwrap().items.iter().find(|x| x.id == t.id).unwrap().deleted.is_some());
            s.restore(&t.id).await.expect("restore");
            s.trash(&t.id).await.unwrap();
            s.delete_forever(&t.id).await.expect("delete");
            // Sends: text with a password, and a file.
            let mut st = model::Send::default();
            st.name = "VC Send".into();
            st.text = "send from VaultCtrl".into();
            st.notes = "vc notes".into();
            st.deletion = vaultcore::bw::api::iso(vaultcore::bw::api::now() + 3 * 86400);
            st.max_access = Some(5);
            let st = s.save_send(&st, None, Some("vcsendpw"), &Default::default()).await.expect("text send");
            assert!(st.has_password);
            println!("VC send link {}", s.send_link(&st));
            let mut sf = model::Send::default();
            sf.kind = 1;
            sf.name = "VC File Send".into();
            sf.deletion = vaultcore::bw::api::iso(vaultcore::bw::api::now() + 86400);
            let sf = s.save_send(&sf, Some(("vc-file.txt".into(), b"file send contents".to_vec())), None, &Default::default()).await.expect("file send");
            println!("VC file send link {}", s.send_link(&sf));
            s.sync().await.unwrap();
            let v = s.vault().unwrap();
            assert!(v.items.iter().all(|i| !i.broken));
            assert_eq!(v.sends.iter().find(|x| x.id == sf.id).unwrap().file_name, "vc-file.txt");
            // The PIN wraps the user key like Bitwarden's.
            let a = s.account();
            let wrapped = session::pin_protect("123456", &a, &s.user_key().unwrap()).unwrap();
            let un = session::pin_unlock("123456", &a, &wrapped).unwrap();
            assert_eq!(un.enc, s.user_key().unwrap().enc);
            assert!(session::pin_unlock("654321", &a, &wrapped).is_err());
            println!("WRITE OK");
        }
        // After the CLI edited "VC Login": the change and its history read back.
        "edit-cli" => {
            let l = find(&v.items, "VC Login");
            println!("VC Login now: password {} history {:?}", l.login.password, l.history.iter().map(|h| h.password.clone()).collect::<Vec<_>>());
            assert_eq!(l.login.password, "Cli-Changed-3");
            println!("EDIT-CLI OK");
        }
        // Organisations: the RSA-wrapped organisation key, collections, and an item made in one.
        "org" => {
            let org = v.orgs.first().expect("an organisation");
            let col = v.collections.iter().find(|c| c.org_id == org.id).expect("a collection");
            println!("org {} collection {}", org.name, col.name);
            assert_eq!(col.name, "Default collection");
            let o = find(&v.items, "CLI Org Login");
            assert_eq!(o.login.password, "Org-Pass-9");
            assert_eq!(o.collection_ids, vec![col.id.clone()]);
            let mut n = Item::new(model::LOGIN);
            n.name = "VC Org Login".into();
            n.org_id = Some(org.id.clone());
            n.login.username = "vc.org".into();
            n.login.password = "Vc-Org-1".into();
            assert!(s.save_item(&n, &[], &Default::default()).await.is_err(), "an organisation item needs a collection");
            let saved = s.save_item(&n, std::slice::from_ref(&col.id), &Default::default()).await.expect("org item");
            assert_eq!(saved.org_id.as_deref(), Some(org.id.as_str()));
            assert_eq!(saved.login.password, "Vc-Org-1");
            s.set_collections(&saved.id, std::slice::from_ref(&col.id)).await.expect("collections");
            println!("ORG OK");
        }
        "argon2" => {
            assert!(matches!(s.account().kdf, Some(vaultcore::bw::crypto::Kdf::Argon2id { .. })), "an Argon2id account");
            let mut n = Item::new(model::LOGIN);
            n.name = "VC Argon Login".into();
            n.login.username = "argon".into();
            n.login.password = "Argon-Item-1".into();
            s.save_item(&n, &[], &Default::default()).await.expect("save");
            println!("ARGON2 OK");
        }
        // Two-step login: turn on the authenticator app and e-mail codes (local mail sink), then log in with each.
        "twofactor" => {
            use reqwest::Method;
            use serde_json::json;
            let p = Pending::start("self", &server, "11111111-2222-4333-8444-555555555555", "VaultCtrl test", &email, Zeroizing::new(password.clone())).await.unwrap();
            let hash = p.hash.to_string();
            let g = s.api.call(Method::POST, "/two-factor/get-authenticator", Some(json!({ "masterPasswordHash": hash }))).await.expect("get-authenticator");

            let key = g["authenticator"]["key"].as_str().or(g["key"].as_str()).unwrap().to_string();
            let uvt = g["userVerificationToken"].as_str().unwrap_or("").to_string();
            let code = vaultcore::bw::totp::Totp::parse(&key).unwrap().code().0;
            s.api.call(Method::PUT, "/two-factor/authenticator", Some(json!({ "key": key, "token": code, "userVerificationToken": uvt, "masterPasswordHash": hash }))).await.expect("enable authenticator");
            let g = s.api.call(Method::POST, "/two-factor/get-email", Some(json!({ "masterPasswordHash": hash }))).await.expect("get-email");
            let uvt = g["userVerificationToken"].as_str().unwrap_or("").to_string();
            let before = std::fs::read_dir("/tmp/vaultctrl-vw/mail").map(|d| d.count()).unwrap_or(0);
            s.api.call(Method::POST, "/two-factor/send-email", Some(json!({ "email": email, "userVerificationToken": uvt }))).await.expect("send-email");
            let mail_code = || {
                std::thread::sleep(std::time::Duration::from_millis(800));
                let mut files: Vec<_> = std::fs::read_dir("/tmp/vaultctrl-vw/mail").unwrap().filter_map(|e| e.ok()).map(|e| e.path()).collect();
                files.sort();
                let text = std::fs::read_to_string(files.last().unwrap()).unwrap();
                let at = text.find("code is: ").expect("a code in the mail") + "code is: ".len();
                text[at..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>()
            };
            let c = mail_code();
            assert!(std::fs::read_dir("/tmp/vaultctrl-vw/mail").unwrap().count() > before);
            s.api.call(Method::PUT, "/two-factor/email", Some(json!({ "email": email, "token": c, "userVerificationToken": uvt, "masterPasswordHash": hash }))).await.expect("enable email");
            // Now a new login must ask.
            let p = Pending::start("self", &server, "99999999-2222-4333-8444-555555555555", "VaultCtrl test", &email, Zeroizing::new(password.clone())).await.unwrap();
            match p.login(None, None).await.unwrap() {
                Login::TwoFactor { providers, details } => {
                    println!("providers {providers:?} details {details}");
                    assert!(providers.contains(&0) && providers.contains(&1));
                }
                _ => panic!("expected two-step login"),
            }
            assert!(p.login(Some((0, "000000".into(), false)), None).await.is_err(), "a wrong code is refused");
            // Codes are single use per period: wait for the next one.
            let t = vaultcore::bw::totp::Totp::parse(&key).unwrap();
            let (_, left) = t.code();
            tokio::time::sleep(std::time::Duration::from_secs(left + 1)).await;
            let ok = match p.login(Some((0, t.code().0, true)), None).await.unwrap() {
                Login::Ok(ok) => ok,
                _ => panic!("authenticator code refused"),
            };
            assert!(ok.two_factor_token.is_some(), "remember-me token");
            p.send_email_code().await.expect("send code");
            let c = mail_code();
            assert!(matches!(p.login(Some((1, c, false)), None).await.unwrap(), Login::Ok(_)), "e-mail code");
            println!("TWOFACTOR OK");
        }
        // Refresh tokens, and logging in with the personal API key.
        "apikey" => {
            use reqwest::Method;
            use serde_json::json;
            let mut t = s.api.tokens();
            let old = t.access.clone();
            t.expires = 0;
            s.api.set_tokens(t);
            s.sync().await.expect("sync after refresh");
            assert!(s.api.tokens().expires > vaultcore::bw::api::now() + 60 && !old.is_empty(), "refreshed");
            let p = Pending::start("self", &server, "11111111-2222-4333-8444-555555555555", "VaultCtrl test", &email, Zeroizing::new(password.clone())).await.unwrap();
            let r = s.api.call(Method::POST, "/accounts/api-key", Some(json!({ "masterPasswordHash": p.hash.to_string() }))).await.expect("api key");
            let secret = r["apiKey"].as_str().unwrap().to_string();
            let client_id = format!("user.{}", s.account().user_id);
            let k = Session::from_api_key("self", &server, "77777777-2222-4333-8444-555555555555", "VaultCtrl test", &client_id, &secret, Zeroizing::new(password.clone()), Arc::new(Mem)).await.expect("api key login");
            let kv = k.vault().unwrap();
            assert_eq!(kv.items.len(), v.items.len());
            assert!(Session::from_api_key("self", &server, "77777777-2222-4333-8444-555555555555", "VaultCtrl test", &client_id, &secret, Zeroizing::new("wrong".into()), Arc::new(Mem)).await.is_err());
            println!("APIKEY OK");
        }
        _ => println!("logged in and decrypted: OK"),
    }
}

// SPDX-License-Identifier: GPL-3.0-only
//! The Bitwarden server API (bitwarden/server, Vaultwarden's src/api), as the official clients call
//! it: the identity server (prelogin, /connect/token for passwords, API keys, two-step login and
//! refresh tokens) and the API (sync, items, folders, collections, attachments, Sends).
//!
//! Requests carry the headers the official clients send (Device-Type, Bitwarden-Client-Name and
//! -Version). The access token is refreshed with the refresh token a minute before it runs out, and
//! once more when the server answers 401.

use std::sync::Mutex;

use anyhow::{Context, anyhow, bail};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroize;

use super::crypto::Kdf;

/// What VaultCtrl tells the server it is: a Linux desktop client (DeviceType.LinuxDesktop = 8).
pub const DEVICE_TYPE: i32 = 8;
pub const CLIENT_NAME: &str = "desktop";
/// Below the version Bitwarden requires for "v2" encrypted accounts (2026.10.2 for desktop), so such
/// an account is refused with a clear message instead of logging in to data VaultCtrl can't read.
pub const CLIENT_VERSION: &str = "2026.9.0";

/// Where the servers are: Bitwarden's US or EU cloud, or a self-hosted Bitwarden or Vaultwarden.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Urls {
    pub api: String,
    pub identity: String,
    pub vault: String,
    pub icons: String,
    /// The start of Send links, followed by "<access id>/<key>" ("https://send.bitwarden.com/#").
    pub send: String,
}

impl Urls {
    /// `region` is "us", "eu" or "self"; `base` the self-hosted address.
    pub fn new(region: &str, base: &str) -> anyhow::Result<Urls> {
        Ok(match region {
            "us" => Urls {
                api: "https://api.bitwarden.com".into(),
                identity: "https://identity.bitwarden.com".into(),
                vault: "https://vault.bitwarden.com".into(),
                icons: "https://icons.bitwarden.net".into(),
                send: "https://send.bitwarden.com/#".into(),
            },
            "eu" => Urls {
                api: "https://api.bitwarden.eu".into(),
                identity: "https://identity.bitwarden.eu".into(),
                vault: "https://vault.bitwarden.eu".into(),
                icons: "https://icons.bitwarden.eu".into(),
                send: "https://vault.bitwarden.eu/#/send/".into(),
            },
            _ => {
                let mut b = base.trim().trim_end_matches('/').to_string();
                if b.is_empty() {
                    bail!("server address missing");
                }
                if !b.contains("://") {
                    b = format!("https://{b}");
                }
                let u = url::Url::parse(&b).context("not a valid server address")?;
                if u.scheme() != "https" && !is_loopback(&u) {
                    bail!("use https:// (plain http only for this device itself, 127.0.0.1)");
                }
                Urls { api: format!("{b}/api"), identity: format!("{b}/identity"), vault: b.clone(), icons: format!("{b}/icons"), send: format!("{b}/#/send/") }
            }
        })
    }
}

fn is_loopback(u: &url::Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

/// The tokens from the identity server.
#[derive(Clone, Default, Serialize, Deserialize, Zeroize)]
#[serde(default)]
pub struct Tokens {
    pub access: String,
    pub refresh: String,
    /// Unix seconds when the access token runs out.
    pub expires: i64,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tokens(…)")
    }
}

/// A successful login: the tokens and the account's keys (still encrypted).
#[derive(Clone, Debug)]
pub struct LoginOk {
    pub tokens: Tokens,
    /// The user key, encrypted with the stretched master key.
    pub key: Option<String>,
    /// The RSA private key, encrypted with the user key.
    pub private_key: Option<String>,
    pub kdf: Option<Kdf>,
    /// "Remember me" token for two-step login, when asked for.
    pub two_factor_token: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Login {
    Ok(LoginOk),
    /// Two-step login needed: the provider numbers (0 authenticator, 1 e-mail, 2 Duo, 3 YubiKey,
    /// 6 organisation Duo, 7 WebAuthn/FIDO2, 8 recovery code) and their details.
    TwoFactor { providers: Vec<i32>, details: Value },
    /// Bitwarden's new-device check: a code was e-mailed.
    NewDevice,
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// A field of a JSON object, whatever its case ("Key", "key").
pub fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    let o = v.as_object()?;
    o.get(name).or_else(|| o.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)).filter(|v| !v.is_null())
}

pub fn field_str(v: &Value, name: &str) -> Option<String> {
    field(v, name).and_then(|x| x.as_str()).map(str::to_string)
}

pub fn field_i64(v: &Value, name: &str) -> Option<i64> {
    field(v, name).and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
}

/// The readable part of an error answer (Bitwarden and Vaultwarden put it in different places).
pub fn error_message(v: &Value) -> Option<String> {
    if let Some(m) = field(v, "ErrorModel").and_then(|e| field_str(e, "Message")) {
        return Some(m);
    }
    if let Some(ve) = field(v, "validationErrors").and_then(|e| e.as_object()) {
        let msgs: Vec<String> = ve.values().filter_map(|a| a.as_array()).flatten().filter_map(|s| s.as_str().map(str::to_string)).collect();
        if !msgs.is_empty() {
            return Some(msgs.join(" "));
        }
    }
    field_str(v, "message").or_else(|| field_str(v, "error_description")).or_else(|| field_str(v, "error"))
}

/// A change was sent, but no answer came back: the server may have done it, or not.
#[derive(Debug)]
pub struct Unsure;
impl std::fmt::Display for Unsure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no answer from the server, so it isn't sure whether this was done. Sync, then check")
    }
}
impl std::error::Error for Unsure {}

/// The server doesn't take this login, or has another account's vault: it may have been set up anew.
#[derive(Debug)]
pub struct Refused(pub String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Refused {}

/// The account got another encryption key elsewhere (the vault synced fine, and this session is locked now).
#[derive(Debug)]
pub struct KeyChanged;
impl std::fmt::Display for KeyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the encryption key of this account was changed on another device")
    }
}
impl std::error::Error for KeyChanged {}

/// What [e] says to you: the server's address may be wrong, or the server can't be reached.
fn unreached(e: reqwest::Error) -> anyhow::Error {
    use std::error::Error;
    let mut at: Option<&dyn Error> = Some(&e);
    while let Some(x) = at {
        if let Some(host) = x.to_string().strip_prefix(SENT_ON) {
            return anyhow!("the server sent this change on to another address ({host}), so it wasn't carried out. Check the server address in VaultCtrl");
        }
        at = x.source();
    }
    anyhow::Error::new(e).context("couldn't reach the server")
}

/// A change's failed request: `Unsure` once it may have reached the server.
fn lost(e: reqwest::Error, change: bool) -> anyhow::Error {
    if change && !(e.is_connect() || e.is_redirect() || e.is_builder()) { Unsure.into() } else { unreached(e) }
}

/// These come from a proxy in front of the server, which may have passed the change on.
fn from_a_proxy(status: reqwest::StatusCode) -> bool {
    matches!(status.as_u16(), 502..=504 | 520..=524)
}

/// The JSON in an answer (Null when it's empty). Something else, such as a proxy's sign-in page, says nothing
/// about what was asked: never "done".
fn understood(text: &str) -> anyhow::Result<Value> {
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(text).map_err(|_| anyhow!("the server's answer wasn't understood"))
}

pub struct Api {
    http: reqwest::Client,
    /// For everything that isn't a GET.
    changes: reqwest::Client,
    pub urls: Urls,
    pub device_id: String,
    pub device_name: String,
    tokens: Mutex<Tokens>,
    /// Called with new tokens after a login or refresh, to keep them.
    on_tokens: Mutex<Option<Box<dyn Fn(&Tokens) + Send + Sync>>>,
    /// "api offline_access" or, for API-key logins, the same scope with the client id kept to refresh.
    client_id: Mutex<String>,
}

const SENT_ON: &str = "vaultctrl-sent-on:";

fn client(changes: bool) -> reqwest::Client {
    reqwest::Client::builder()
        // (No Referer: after a redirect it would give the full address here to the other server.)
        .referer(false)
        .user_agent(concat!("VaultCtrl/", env!("CARGO_PKG_VERSION"), " (Linux)"))
        .timeout(std::time::Duration::from_secs(60))
        .connect_timeout(std::time::Duration::from_secs(15))
        .https_only(false)
        // A token or the password's hash never follows a redirect to another server.
        .redirect(reqwest::redirect::Policy::custom(move |a| {
            let same = a.previous().first().is_some_and(|f| f.scheme() == a.url().scheme() && f.host_str() == a.url().host_str() && f.port_or_known_default() == a.url().port_or_known_default());
            // After 301, 302 or 303 a change goes on as a GET: its "200 OK" would only say that the page is there.
            if changes && !(same && matches!(a.status().as_u16(), 307 | 308)) {
                let host = a.url().host_str().unwrap_or("").to_string();
                return a.error(format!("{SENT_ON}{host}"));
            }
            if same && a.previous().len() <= 5 { a.follow() } else { a.error("the server sent VaultCtrl to another address") }
        }))
        .build()
        .expect("HTTP client")
}

impl Api {
    pub fn new(urls: Urls, device_id: &str, device_name: &str) -> Api {
        Api { http: client(false), changes: client(true), urls, device_id: device_id.into(), device_name: device_name.into(), tokens: Mutex::new(Tokens::default()), on_tokens: Mutex::new(None), client_id: Mutex::new(CLIENT_NAME.into()) }
    }

    pub fn set_tokens(&self, t: Tokens) {
        if let Ok(mut m) = self.tokens.lock() {
            *m = t;
        }
    }

    pub fn tokens(&self) -> Tokens {
        self.tokens.lock().map(|t| t.clone()).unwrap_or_default()
    }

    pub fn on_tokens(&self, f: impl Fn(&Tokens) + Send + Sync + 'static) {
        if let Ok(mut m) = self.on_tokens.lock() {
            *m = Some(Box::new(f));
        }
    }

    fn store_tokens(&self, t: &Tokens) {
        self.set_tokens(t.clone());
        if let Ok(m) = self.on_tokens.lock() {
            if let Some(f) = m.as_ref() {
                f(t);
            }
        }
    }

    fn request(&self, method: Method, url: impl reqwest::IntoUrl) -> reqwest::RequestBuilder {
        let c = if method == Method::GET { &self.http } else { &self.changes };
        self.client_headers(c.request(method, url))
    }

    fn client_headers(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.header("Device-Type", DEVICE_TYPE.to_string())
            .header("Bitwarden-Client-Name", CLIENT_NAME)
            .header("Bitwarden-Client-Version", CLIENT_VERSION)
            .header("Accept", "application/json")
            .header("Cache-Control", "no-store")
    }

    // ------------------------------------------------------------------------------- identity

    /// The account's KDF settings, and the salt when the server keeps one apart from the e-mail.
    pub async fn prelogin(&self, email: &str) -> anyhow::Result<(Kdf, Option<String>)> {
        let r = self.request(Method::POST, format!("{}/accounts/prelogin", self.urls.identity)).json(&json!({ "email": email.trim() })).send().await.map_err(unreached)?;
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            bail!("{}", error_message(&v).unwrap_or_else(|| format!("the server answered {status}")));
        }
        let kdf = Kdf::from_server(field_i64(&v, "kdf").unwrap_or(0), field_i64(&v, "kdfIterations"), field_i64(&v, "kdfMemory"), field_i64(&v, "kdfParallelism"));
        Ok((kdf, field_str(&v, "salt").filter(|s| !s.is_empty())))
    }

    async fn token(&self, form: Vec<(&str, String)>) -> anyhow::Result<Login> {
        let r = self.request(Method::POST, format!("{}/connect/token", self.urls.identity)).form(&form).send().await.map_err(unreached)?;
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if status.is_success() {
            let t = Tokens {
                access: field_str(&v, "access_token").ok_or_else(|| anyhow!("no access token in the answer"))?,
                refresh: field_str(&v, "refresh_token").unwrap_or_default(),
                expires: now() + field_i64(&v, "expires_in").unwrap_or(3600),
            };
            self.store_tokens(&t);
            let kdf = field_i64(&v, "Kdf").map(|k| Kdf::from_server(k, field_i64(&v, "KdfIterations"), field_i64(&v, "KdfMemory"), field_i64(&v, "KdfParallelism")));
            // Newer servers put the protected user key under UserDecryptionOptions too.
            let key = field_str(&v, "Key").or_else(|| {
                field(&v, "UserDecryptionOptions").and_then(|o| field(o, "MasterPasswordUnlock")).and_then(|m| field_str(m, "MasterKeyEncryptedUserKey"))
            });
            let private_key = field_str(&v, "PrivateKey").or_else(|| {
                field(&v, "AccountKeys").and_then(|a| field(a, "publicKeyEncryptionKeyPair")).and_then(|p| field_str(p, "wrappedPrivateKey"))
            });
            return Ok(Login::Ok(LoginOk { tokens: t, key, private_key, kdf, two_factor_token: field_str(&v, "TwoFactorToken") }));
        }
        if let Some(p) = field(&v, "TwoFactorProviders2").and_then(|p| p.as_object()).filter(|o| !o.is_empty()) {
            let mut providers: Vec<i32> = p.keys().filter_map(|k| k.parse().ok()).collect();
            providers.sort();
            return Ok(Login::TwoFactor { providers, details: Value::Object(p.clone()) });
        }
        let msg = error_message(&v).unwrap_or_else(|| format!("the server answered {status}"));
        if msg.eq_ignore_ascii_case("new device verification required") {
            return Ok(Login::NewDevice);
        }
        if field(&v, "SsoOrganizationIdentifier").is_some() {
            bail!("this account must sign in with SSO, which VaultCtrl doesn't support");
        }
        if matches!(status.as_u16(), 400 | 401) {
            return Err(Refused(msg).into());
        }
        bail!("{msg}")
    }

    fn device_form(&self, form: &mut Vec<(&str, String)>) {
        form.push(("deviceType", DEVICE_TYPE.to_string()));
        form.push(("deviceIdentifier", self.device_id.clone()));
        form.push(("deviceName", self.device_name.clone()));
    }

    /// Logs in with the e-mail and the master password hash. `two_factor` is (provider, code, remember).
    pub async fn login_password(&self, email: &str, password_hash: &str, two_factor: Option<(i32, String, bool)>, new_device_otp: Option<String>) -> anyhow::Result<Login> {
        if let Ok(mut c) = self.client_id.lock() {
            *c = CLIENT_NAME.into();
        }
        let mut form = vec![("grant_type", "password".to_string()), ("username", email.trim().to_string()), ("password", password_hash.to_string()), ("scope", "api offline_access".into()), ("client_id", CLIENT_NAME.into())];
        self.device_form(&mut form);
        if let Some((provider, code, remember)) = two_factor {
            form.push(("twoFactorToken", code));
            form.push(("twoFactorProvider", provider.to_string()));
            form.push(("twoFactorRemember", if remember { "1" } else { "0" }.into()));
        }
        if let Some(otp) = new_device_otp {
            form.push(("newDeviceOtp", otp));
        }
        self.token(form).await
    }

    /// Logs in with a personal API key ("user.…" client id and its secret).
    pub async fn login_api_key(&self, client_id: &str, secret: &str) -> anyhow::Result<Login> {
        let mut form = vec![("grant_type", "client_credentials".to_string()), ("client_id", client_id.trim().to_string()), ("client_secret", secret.trim().to_string()), ("scope", "api".into())];
        self.device_form(&mut form);
        let r = self.token(form).await;
        if let Ok(mut c) = self.client_id.lock() {
            *c = client_id.trim().into();
        }
        r
    }

    /// Asks for the e-mail with a two-step login code (provider 1).
    pub async fn send_email_code(&self, email: &str, password_hash: &str) -> anyhow::Result<()> {
        self.anonymous(Method::POST, "/two-factor/send-email-login", json!({ "email": email.trim(), "masterPasswordHash": password_hash, "deviceIdentifier": self.device_id })).await.map(|_| ())
    }

    /// Asks Bitwarden to e-mail the new-device code again.
    pub async fn resend_new_device_code(&self, email: &str, password_hash: &str) -> anyhow::Result<()> {
        self.anonymous(Method::POST, "/accounts/resend-new-device-otp", json!({ "email": email.trim(), "masterPasswordHash": password_hash })).await.map(|_| ())
    }

    async fn anonymous(&self, method: Method, path: &str, body: Value) -> anyhow::Result<Value> {
        let r = self.request(method, format!("{}{}", self.urls.api, path)).json(&body).send().await.map_err(unreached)?;
        let status = r.status();
        let text = r.text().await.unwrap_or_default();
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        if !status.is_success() {
            bail!("{}", error_message(&v).unwrap_or_else(|| format!("the server answered {status}")));
        }
        Ok(v)
    }

    /// Gets a new access token with the refresh token.
    pub async fn refresh(&self) -> anyhow::Result<()> {
        let t = self.tokens();
        if t.refresh.is_empty() {
            bail!("signed out: log in again");
        }
        let client_id = self.client_id.lock().map(|c| c.clone()).unwrap_or_else(|_| CLIENT_NAME.into());
        let client_id = if client_id.starts_with("user.") { CLIENT_NAME.to_string() } else { client_id };
        let form = vec![("grant_type", "refresh_token".to_string()), ("client_id", client_id), ("refresh_token", t.refresh.clone())];
        match self.token(form).await {
            Ok(Login::Ok(mut ok)) => {
                // Bitwarden may not send a new refresh token: keep the one we have.
                if ok.tokens.refresh.is_empty() {
                    ok.tokens.refresh = t.refresh.clone();
                    self.store_tokens(&ok.tokens);
                }
                Ok(())
            }
            Ok(_) => bail!("the server wants you to log in again"),
            // (A 400 or 401 without any words of the server's may be a proxy's or the Wi-Fi's page. It still counts as
            // refused, which only makes logging out more careful.)
            Err(e) if e.downcast_ref::<Refused>().is_some_and(|r| !r.0.starts_with("the server answered ")) => Err(e.context("your session ended: log in again")),
            // (Not reached, or a proxy's page: the login may still be good.)
            Err(e) => Err(e),
        }
    }

    // ------------------------------------------------------------------------------- the API

    async fn ensure_token(&self) -> anyhow::Result<String> {
        let t = self.tokens();
        if t.access.is_empty() {
            bail!("signed out: log in again");
        }
        if t.expires - now() < 60 {
            self.refresh().await?;
            return Ok(self.tokens().access);
        }
        Ok(t.access.clone())
    }

    async fn send(&self, method: Method, url: &str, body: Option<&Value>) -> anyhow::Result<reqwest::Response> {
        let mut retried = false;
        loop {
            let token = self.ensure_token().await?;
            let mut rb = self.request(method.clone(), url).bearer_auth(&token);
            if let Some(b) = body {
                rb = rb.json(b);
            }
            let r = rb.send().await.map_err(|e| lost(e, method != Method::GET))?;
            if r.status() == reqwest::StatusCode::UNAUTHORIZED && !retried {
                retried = true;
                self.refresh().await?;
                continue;
            }
            return Ok(r);
        }
    }

    /// An authenticated API call; `path` starts with "/". Returns the JSON answer (Null when empty).
    pub async fn call(&self, method: Method, path: &str, body: Option<Value>) -> anyhow::Result<Value> {
        let url = format!("{}{}", self.urls.api, path);
        let change = method != Method::GET;
        let r = self.send(method, &url, body.as_ref()).await?;
        let status = r.status();
        if change && from_a_proxy(status) {
            return Err(Unsure.into());
        }
        let text = match r.text().await {
            Ok(t) => t,
            Err(_) if !status.is_success() => String::new(),
            Err(e) => return Err(lost(e, change)),
        };
        let v = understood(&text);
        // (The change may have been passed on before that page came back.)
        if change && status.is_success() && v.is_err() {
            return Err(Unsure.into());
        }
        if !status.is_success() {
            let msg = v.ok().as_ref().and_then(error_message).unwrap_or_else(|| format!("the server answered {status}"));
            if status == reqwest::StatusCode::UNAUTHORIZED {
                return Err(Refused(msg).into());
            }
            bail!("{msg}");
        }
        v
    }

    pub async fn sync(&self) -> anyhow::Result<Value> {
        self.call(Method::GET, "/sync?excludeDomains=true", None).await
    }

    /// Downloads bytes from a full or server-relative URL (attachments, Send files). Bitwarden's own
    /// storage (Azure) URLs are signed and get no token.
    pub async fn download(&self, url: &str) -> anyhow::Result<Vec<u8>> {
        let full = if url.starts_with("http") { url.to_string() } else { format!("{}{}", self.urls.vault, url) };
        let ours = [&self.urls.api, &self.urls.vault, &self.urls.identity].iter().any(|b| full.starts_with(b.as_str()));
        let r = if ours { self.send(Method::GET, &full, None).await? } else { self.http.get(&full).send().await.context("couldn't download")? };
        if !r.status().is_success() {
            bail!("the server answered {}", r.status());
        }
        Ok(r.bytes().await?.to_vec())
    }

    /// Uploads an encrypted file in a multipart form (Vaultwarden and self-hosted "direct" uploads).
    pub async fn upload(&self, path: &str, file_name: &str, data: Vec<u8>) -> anyhow::Result<()> {
        let url = format!("{}{}", self.urls.api, path);
        let mut retried = false;
        loop {
            let token = self.ensure_token().await?;
            let part = reqwest::multipart::Part::bytes(data.clone()).file_name(file_name.to_string()).mime_str("application/octet-stream")?;
            let form = reqwest::multipart::Form::new().part("data", part);
            let r = self.request(Method::POST, &url).bearer_auth(&token).multipart(form).send().await.map_err(|e| lost(e, true))?;
            if r.status() == reqwest::StatusCode::UNAUTHORIZED && !retried {
                retried = true;
                self.refresh().await?;
                continue;
            }
            let status = r.status();
            if !status.is_success() {
                let v: Value = r.json().await.unwrap_or(Value::Null);
                bail!("{}", error_message(&v).unwrap_or_else(|| format!("the server answered {status}")));
            }
            return understood(&r.text().await.map_err(|e| lost(e, true))?).map(|_| ());
        }
    }

    /// Uploads to Bitwarden's cloud storage (Azure block blob, "fileUploadType": 1).
    pub async fn upload_azure(&self, url: &str, data: Vec<u8>) -> anyhow::Result<()> {
        let r = self
            .changes
            .put(url)
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-version", "2020-04-08")
            .header("x-ms-date", httpdate_now())
            .body(data)
            .send()
            .await
            .context("couldn't upload")?;
        // The storage answers "201 Created" to a stored file, nothing else.
        if r.status() != reqwest::StatusCode::CREATED {
            bail!("the storage answered {}", r.status());
        }
        Ok(())
    }

    /// Fetches a website icon from the icon service (only when "Show website icons" is on).
    pub async fn icon(&self, host: &str) -> anyhow::Result<Vec<u8>> {
        let r = self.http.get(format!("{}/{}/icon.png", self.urls.icons, host)).send().await?;
        if !r.status().is_success() {
            bail!("no icon");
        }
        Ok(r.bytes().await?.to_vec())
    }

    /// The public HTTP client, for Have I Been Pwned.
    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }
}

fn httpdate_now() -> String {
    // RFC 1123, e.g. "Sun, 06 Nov 1994 08:49:37 GMT".
    let secs = now();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, rem % 3600 / 60, rem % 60);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
    let (y, mo, d) = civil(days);
    let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(mo - 1) as usize];
    format!("{wd}, {d:02} {mon} {y} {h:02}:{m:02}:{s:02} GMT")
}

/// Days since 1970-01-01 to (year, month, day) (Howard Hinnant's algorithm).
pub fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// ISO 8601 in UTC with milliseconds, as the server writes dates ("2026-12-14T10:00:00.000Z").
pub fn iso_now() -> String {
    iso(now())
}

pub fn iso(secs: i64) -> String {
    let (y, mo, d) = civil(secs.div_euclid(86_400));
    let rem = secs.rem_euclid(86_400);
    format!("{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}.000Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Unix seconds from an ISO 8601 date in UTC ("2026-12-14T10:00:00.123456Z"); None when unreadable.
pub fn parse_iso(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, time) = s.split_once('T')?;
    let mut dp = date.split('-');
    let (y, m, d): (i64, i64, i64) = (dp.next()?.parse().ok()?, dp.next()?.parse().ok()?, dp.next()?.parse().ok()?);
    let time = time.trim_end_matches('Z');
    let (time, offset) = match time.rfind(['+', '-']) {
        Some(i) if i >= 5 => (&time[..i], Some(&time[i..])),
        _ => (time, None),
    };
    let mut tp = time.split(':');
    let (h, mi): (i64, i64) = (tp.next()?.parse().ok()?, tp.next()?.parse().ok()?);
    let sec: f64 = tp.next().unwrap_or("0").parse().ok()?;
    // Days from civil (inverse of civil()).
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let mut t = days * 86_400 + h * 3600 + mi * 60 + sec as i64;
    if let Some(off) = offset {
        let sign = if off.starts_with('-') { -1 } else { 1 };
        let mut op = off[1..].split(':');
        let oh: i64 = op.next()?.parse().ok()?;
        let om: i64 = op.next().unwrap_or("0").parse().ok()?;
        t -= sign * (oh * 3600 + om * 60);
    }
    Some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(parse_iso("2026-12-14T10:20:30.123456Z"), Some(1_797_243_630));
        assert_eq!(iso(1_797_243_630), "2026-12-14T10:20:30.000Z");
        assert_eq!(parse_iso("2024-02-29T00:00:00+01:00"), parse_iso("2024-02-28T23:00:00Z"));
    }

    #[test]
    fn urls() {
        assert_eq!(Urls::new("self", "vault.example.org/").unwrap().api, "https://vault.example.org/api");
        assert!(Urls::new("self", "http://vault.example.org").is_err());
        assert_eq!(Urls::new("self", "http://127.0.0.1:8080").unwrap().identity, "http://127.0.0.1:8080/identity");
    }

    #[test]
    fn errors() {
        let v = json!({"message": "The model state is invalid.", "validationErrors": {"": ["Username or password is incorrect. Try again"]}});
        assert_eq!(error_message(&v).unwrap(), "Username or password is incorrect. Try again");
        let v = json!({"error": "invalid_grant", "ErrorModel": {"Message": "new device verification required"}});
        assert_eq!(error_message(&v).unwrap(), "new device verification required");
    }

    /// A server on this computer that gives every request the same answer.
    fn answering(status: &'static str, body: &'static str) -> Api {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut c in l.incoming().flatten() {
                let _ = c.read(&mut [0u8; 8192]);
                let _ = write!(c, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            }
        });
        let a = Api::new(Urls::new("self", &format!("http://{at}")).unwrap(), "test", "test");
        a.set_tokens(Tokens { access: "made-up".into(), refresh: "made-up".into(), expires: now() + 3600 });
        a
    }

    #[tokio::test]
    async fn a_change_that_would_go_on_as_a_get_isnt_done() {
        use std::io::{Read, Write};
        // Sends /api/old on to /new, says yes there, and keeps what it was asked.
        let moved = |status: u16| {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let (at, seen) = (l.local_addr().unwrap(), std::sync::Arc::new(Mutex::new(vec![])));
            let log = seen.clone();
            std::thread::spawn(move || {
                for mut c in l.incoming().flatten() {
                    let mut b = [0u8; 8192];
                    let n = c.read(&mut b).unwrap_or(0);
                    let line = String::from_utf8_lossy(&b[..n]).lines().next().unwrap_or("").replace(" HTTP/1.1", "");
                    let head = if line.ends_with("/api/old") { format!("{status} Moved\r\nLocation: /new") } else { "200 OK".into() };
                    log.lock().unwrap().push(line);
                    let _ = write!(c, "HTTP/1.1 {head}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            });
            let a = Api::new(Urls::new("self", &format!("http://{at}")).unwrap(), "test", "test");
            a.set_tokens(Tokens { access: "made-up".into(), refresh: "made-up".into(), expires: now() + 3600 });
            (a, seen)
        };
        for status in [301, 302, 303] {
            for m in [Method::DELETE, Method::POST, Method::PUT] {
                let (a, seen) = moved(status);
                let e = a.call(m.clone(), "/old", None).await.unwrap_err();
                assert!(!e.is::<Unsure>() && e.to_string().contains("(127.0.0.1), so it wasn't carried out"), "{status} {m}: {e:#}");
                // Sent once, and nothing went on.
                assert_eq!(*seen.lock().unwrap(), [format!("{m} /api/old")]);
            }
        }
        // With 307 and 308 the change itself goes on, and what is only read may always go on.
        for (status, m) in [(307, Method::DELETE), (308, Method::DELETE), (302, Method::GET)] {
            let (a, seen) = moved(status);
            assert!(a.call(m.clone(), "/old", None).await.is_ok());
            assert_eq!(*seen.lock().unwrap(), [format!("{m} /api/old"), format!("{m} /new")]);
        }
    }

    #[tokio::test]
    async fn a_web_page_is_no_yes() {
        // A proxy's sign-in page comes with "200 OK" too: the item or Send isn't deleted then.
        assert!(answering("200 OK", "<!DOCTYPE html><html>Sign in</html>").call(Method::DELETE, "/sends/1", None).await.is_err());
        // Servers answer a delete with nothing at all, and other changes with JSON.
        assert_eq!(answering("200 OK", "").call(Method::DELETE, "/sends/1", None).await.unwrap(), Value::Null);
        assert_eq!(answering("200 OK", "{\"id\":\"1\"}").call(Method::PUT, "/sends/1", None).await.unwrap()["id"], "1");
        // A refusal is one; an answer from a proxy leaves it open.
        let e = answering("500 Internal Server Error", "<html>").call(Method::DELETE, "/sends/1", None).await.unwrap_err();
        assert!(e.to_string().contains("500") && !e.is::<Unsure>(), "{e}");
        assert!(answering("502 Bad Gateway", "<html>").call(Method::DELETE, "/sends/1", None).await.unwrap_err().is::<Unsure>());
        assert!(!answering("502 Bad Gateway", "<html>").call(Method::GET, "/sends/1", None).await.unwrap_err().is::<Unsure>());
    }
}

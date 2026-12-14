# VaultCtrl for Linux phones

VaultCtrl is a native password manager for your **Bitwarden** or **Vaultwarden** vault. It speaks the Bitwarden client protocol itself, in Rust: your master password, PIN and keys stay on the phone, and everything is encrypted and decrypted there, exactly as the official Bitwarden apps do it. It works with Bitwarden's US and EU cloud and with self-hosted Bitwarden or Vaultwarden servers.

A native Rust + GTK4/libadwaita app for postmarketOS / Alpine with Phosh, built and tested on the Fairphone 6. Part of the VKNXWorks Ctrl series, in its Ctrl Tonal look (VaultCtrl's colour is blue).

VaultCtrl is not made by or affiliated with Bitwarden Inc. or the Vaultwarden project.

## Features

**Account**
- bitwarden.com, bitwarden.eu or your own server (Vaultwarden or self-hosted Bitwarden)
- Log in with e-mail and master password (PBKDF2-SHA256 and Argon2id with your account's settings, checked against Bitwarden's minimums and maximums), or with a personal API key
- Two-step login: authenticator app (TOTP), e-mail code (send again), YubiKey OTP, Duo (opens in the browser; the answer comes back through `bitwarden://` links, or paste it), "remember me"
- Bitwarden's new-device verification (e-mailed code, send again)
- Refresh tokens: the session renews itself; sync on unlock and by hand; an offline copy of the vault when the server can't be reached
- Organisations and collections (the organisation keys arrive RSA-encrypted and are opened with your private key)

**Vault**
- Laid out like the Bitwarden mobile app: search, favourites, item types with counts, verification codes, folders, collections, trash
- Every item type: logins (username, password, authenticator key, websites with their match detection, passkeys kept intact), cards, identities, secure notes, SSH keys; newer types (bank account, driver's licence, passport) are shown and their fields can be edited
- Custom fields (text, hidden, checkbox, linked), password history, master password re-prompt, item keys
- Create, edit, clone, favourite, move to the trash, restore, delete for good; a changed password goes into the password history; organisation items with their collections, and changing an item's collections
- Attachments: download (decrypted on the phone), add, delete
- Verification codes (TOTP: SHA-1/256/512, 1-10 digits, any period, Steam Guard) with a countdown ring
- Copy buttons everywhere; copied secrets are marked for clipboard managers (`x-kde-passwordManagerHint`) and cleared after the time you choose (never, 10 s … 5 min), and when the vault locks
- Optional website icons from your server's icon service
- Folders: add, rename, delete

**Send**: list, new text or file Send with Bitwarden's options (deletion date, expiry, maximum views, password, hide the text, hide my e-mail, private notes, disable), edit, remove the password, delete, copy the link. Links work with the official apps and the web.

**Generator**: passwords (5-128 characters, A-Z, a-z, 0-9, !@#$%^&*, minimum numbers and special characters, avoid ambiguous characters), passphrases (EFF's long word list, 3-20 words, separator, capitalise, include a number), usernames (random word, plus-addressed e-mail, catch-all e-mail); history until the vault locks; also from the item editor.

**Vault health**: weak passwords (a zxcvbn-like estimate), reused passwords, exposed passwords (Have I Been Pwned with k-anonymity: only the first 5 characters of each password's SHA-1 leave the phone), websites on plain http://; check one password from the editor.

**Locking**: master password, PIN (Bitwarden's PIN unlock: the user key wrapped by a key your account's KDF makes from the PIN; optionally only after the master password was used once since VaultCtrl started; after 5 wrong PINs the master password is needed) and fingerprint (fprintd; needs the master password or PIN after the phone restarts and every 72 hours). Vault timeout: immediately, 1-30 minutes, 1 or 4 hours, when VaultCtrl restarts, or never; lock or log out when it runs out; lock when the phone locks.

**Quick search** (instead of autofill, see below): a small window to find an item and copy its username, password, code or card number, from the launcher's long-press menu, `vaultctrl --quick` or Ctrl+K. It unlocks first when needed.

**Series features**: theme (System, Light, Dark, Black), colour from wallpaper (the phone's accent colour, on by default), reduce transparency, settings backup and restore (JSON, never your vault), You page, English, Dutch, French and German following the phone's language, launcher actions (Quick search, New login, Generator, Lock vault).

## Security

- Cryptography as in the Bitwarden SDK: AES-256-CBC with HMAC-SHA256 cipher strings (the MAC is checked in constant time before anything is decrypted; the old MAC-less type 0 only with an AES-only key, as the SDK does), HKDF-stretched keys, RSA-2048-OAEP for organisation keys, encrypted attachments and Send files. The SDK's own test vectors are part of `cargo test`.
- Keys and decrypted items wipe their memory when dropped (zeroize); locking drops the keys and the decrypted vault. Text shown in GTK widgets can't be wiped that way, which is why locking also closes every screen.
- On disk (`~/.local/share/vaultctrl`, mode 0600) everything is sealed with AES-256-GCM under a key kept in the keyring (gnome-keyring): the account (its keys still encrypted with your master key, as on the server), the tokens, the offline copy (still encrypted with the vault's keys) and the PIN- and fingerprint-wrapped keys. The settings file holds no secrets.
- No secrets are ever logged. The only network traffic is to your Bitwarden/Vaultwarden server, Have I Been Pwned (when you ask), and the icon service (when you turn it on).
- RSA decryption uses the `rsa` crate, which isn't constant-time (RUSTSEC-2023-0071). It only ever decrypts organisation keys from your own sync, on the phone, with no one able to time it from outside.

## Install

On the phone:

```
sudo apk add gtk4.0 libadwaita gnome-keyring
tar xzf VaultCtrl-Linux-1.0.0-aarch64-alpine.tar.gz
cd VaultCtrl-Linux-1.0.0-aarch64-alpine
sh install.sh
```

This installs VaultCtrl for you in `~/.local` (no root). Fingerprint unlock uses fprintd when it's there. For Duo two-step login, let VaultCtrl open `bitwarden://` links (Settings › On this phone).

A self-hosted server with a certificate from your own CA: add the CA to the phone's trust store (`/usr/local/share/ca-certificates`, then `sudo update-ca-certificates`); VaultCtrl uses the system's certificates. Plain `http://` is only accepted for 127.0.0.1.

## Build

Cross-compiled on a PC, never on the phone:

```
scripts/make-sysroot.sh            # once: Alpine aarch64 sysroot with GTK and libadwaita
scripts/make-release.sh            # target/release-pkg/VaultCtrl-Linux-<version>-aarch64-alpine.tar.gz
PHONE=user@172.16.42.1 scripts/install-phone.sh
```

`cargo build` and `cargo test` on the PC for quick checks. `tests/vaultwarden.rs` runs the protocol against a real server (a local Vaultwarden on 127.0.0.1 with throwaway accounts) in phases: reading items made by the official Bitwarden CLI, writing every kind of item, attachment and Send that the CLI then reads, organisations and collections, Argon2id accounts, two-step login (authenticator and e-mail) and API keys with refresh tokens. Translations: `python3 -I scripts/i18n.py` builds `data/i18n/{nl,fr,de}.json` from `data/i18n/manual-*.json`. The app icon is drawn by `scripts/make-icon.py`.

For checking screens: `VAULTCTRL_TEST=1` runs a separate instance (app id `com.vknxworks.VaultCtrl.Test`, its own folders and keyring items); `VAULTCTRL_TAB=vault|send|generator|settings`, `VAULTCTRL_PAGE=you|health|folders|codes|trash|quick|lock|item:<name>|edit:<name>|new:<type>|send:<name>|list:<type>|settings-end`; test instances also take `VAULTCTRL_TEST_LOGIN="https://server|e-mail|password"`, `VAULTCTRL_TEST_UNLOCK="password"` and `VAULTCTRL_TEST_KEYS_DIR=<dir>` (keys in files instead of the keyring, for headless checks).

## Licence

GPL-3.0-only (see LICENSE). The EFF long word list (`data/eff-large-wordlist.txt`) is by the Electronic Frontier Foundation, CC BY 3.0.

## Not possible on Phosh

- **Autofill**: Phosh and GTK have no autofill or credential-provider service that other apps ask, so VaultCtrl can't fill in passwords in other apps or the browser. Quick search with copy (and clipboard clearing) is the replacement.
- **Typing for you (`vaultctrl --type`)**: not offered. The Wayland virtual-keyboard protocol would let VaultCtrl type into whichever window has focus, but nothing tells it which window or field that is (it could be a chat box or a terminal), and non-ASCII characters depend on the keymap. Sending a password as keystrokes blind isn't safe, so VaultCtrl doesn't.
- **Passkeys and FIDO2/WebAuthn two-step login**: a native app can't use passkeys or security keys for a Bitwarden server on Phosh (WebAuthn is tied to the web vault's origin and there's no platform authenticator). Passkeys stored with your logins are kept intact. Use an authenticator app or e-mail as two-step method.
- **SSO, "log in with device" and key-connector accounts**: not supported; these accounts need the master password login.
- **Bitwarden's new "v2" account encryption** (COSE, XChaCha20-Poly1305): not supported yet. VaultCtrl announces itself as a client older than the version Bitwarden requires for v2 accounts, so such accounts get a clear message instead of an unreadable vault.
- **Live sync (push)**: Bitwarden's push notifications (SignalR) aren't used; VaultCtrl syncs when it unlocks and when you ask.
- **Hiding from screenshots and the task switcher**: Phosh has no way for an app to block screenshots or blank its preview.
- **Multiple accounts at once**: one account at a time (log out to switch).
- **Username forwarding services** (SimpleLogin, addy.io and others) aren't part of the generator.

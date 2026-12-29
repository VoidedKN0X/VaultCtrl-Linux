# VaultCtrl for Linux phones

[![Tests](https://github.com/VoidedKN0X/VaultCtrl-Linux/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/VoidedKN0X/VaultCtrl-Linux/actions/workflows/ci.yml) [![Latest release](https://img.shields.io/github/v/release/VoidedKN0X/VaultCtrl-Linux?label=release)](https://github.com/VoidedKN0X/VaultCtrl-Linux/releases/latest) [![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)

VaultCtrl is a native password manager for your **Bitwarden** or **Vaultwarden** vault. It speaks the Bitwarden client protocol itself, in Rust: your master password, PIN and keys stay on the phone, and everything is encrypted and decrypted there, exactly as the official Bitwarden apps do it. It works with Bitwarden's US and EU cloud and with self-hosted Bitwarden or Vaultwarden servers.

A native Rust + GTK4/libadwaita app for postmarketOS / Alpine with Phosh, built and tested on the Fairphone 6. Part of the VKNXWorks Ctrl series, in its Ctrl Tonal look (VaultCtrl's colour is blue).

VaultCtrl is not made by or affiliated with Bitwarden Inc. or the Vaultwarden project.

## Screenshots

<p><img src="data/screenshots/1-vault.png" width="200" alt="Your Bitwarden vault"> <img src="data/screenshots/2-item.png" width="200" alt="A login with its verification code"> <img src="data/screenshots/3-generator.png" width="200" alt="Password generator"></p>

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

**Locking**: master password, PIN (Bitwarden's PIN unlock: the user key wrapped by a key your account's KDF makes from the PIN; optionally only after the master password was used once since VaultCtrl started; after 5 wrong PINs the master password is needed; the count is also kept in the keyring, so putting an older copy of VaultCtrl's files back doesn't give new tries) and fingerprint (fprintd; needs the master password or PIN after the phone restarts and every 72 hours). Vault timeout: immediately, 1-30 minutes, 1 or 4 hours, when VaultCtrl restarts, or never; lock or log out when it runs out; lock when the phone locks its screen or goes to sleep.

**Quick search** (instead of autofill, see below): a small window to find an item and copy its username, password, code or card number, from the launcher's long-press menu, `vaultctrl --quick` or Ctrl+K. It unlocks first when needed.

**Series features**: theme (System, Light, Dark, Black), colour from wallpaper (the phone's accent colour, on by default), reduce transparency, settings backup and restore (JSON, never your vault), You page, English, Dutch, French and German following the phone's language, launcher actions (Quick search, New login, Generator, Lock vault).

**Short vibrations** when you switch tabs, flip a switch, copy something, make a new password in the generator or type your PIN; a firmer one after a wrong PIN. They follow the phone's own feedback setting (feedbackd): on silent nothing vibrates. The app has no switch of its own for them.

## Install

**With apk (recommended).** Add the [Ctrl apk repository](https://github.com/VoidedKN0X/ctrl-apk) to the phone once (three commands, in its README), then:

```sh
sudo apk add vaultctrl
```

It installs in `/usr` with everything it needs, and updates with the rest of the system (`sudo apk upgrade`, or GNOME Software's updates).

**Or by hand, from a release:**

On the phone:

```
sudo apk add gtk4.0 libadwaita gnome-keyring
tar xzf VaultCtrl-Linux-<version>-aarch64-alpine.tar.gz
cd VaultCtrl-Linux-<version>-aarch64-alpine
sh install.sh
```

This installs VaultCtrl for you in `~/.local` (no root). Fingerprint unlock uses fprintd when it's there. For Duo two-step login, let VaultCtrl open `bitwarden://` links (Settings › On this phone).

A self-hosted server with a certificate from your own CA: add the CA to the phone's trust store (`/usr/local/share/ca-certificates`, then `sudo update-ca-certificates`); VaultCtrl uses the system's certificates. Plain `http://` is only accepted for 127.0.0.1.

## Built by GitHub

**Built by GitHub, not on a personal computer.** Releases are built by [GitHub Actions](.github/workflows/ci.yml)
from the code in this repository, natively on aarch64 in Alpine edge, after the tests pass; the job that
builds has no secrets and the job that publishes runs none of the app's code.

**Check a download.** Compare `sha256sum VaultCtrl-Linux-<version>-aarch64-alpine.tar.gz` with the SHA-256 in
the release notes, and check where it was built with the [GitHub CLI](https://cli.github.com/):
`gh attestation verify VaultCtrl-Linux-<version>-aarch64-alpine.tar.gz -R VoidedKN0X/VaultCtrl-Linux --signer-workflow VoidedKN0X/ctrl-apk/.github/workflows/app-release.yml`
(the release workflow is shared by all Ctrl apps and lives in the Ctrl apk repository).

## Privacy

VaultCtrl has no server of its own and no analytics. It only talks to:

- **your Bitwarden or Vaultwarden server**
- **Have I Been Pwned** (api.pwnedpasswords.com), only when you check passwords: the first 5 characters
  of each password's SHA-1
- **the icon service**, only when you turn website icons on: it learns which websites are in your vault

The links on the You page and the links you tap open in your browser.

## Security

- Cryptography as in the Bitwarden SDK: AES-256-CBC with HMAC-SHA256 cipher strings (the MAC is checked in constant time before anything is decrypted; the old MAC-less type 0 only with an AES-only key, as the SDK does), HKDF-stretched keys, RSA-2048-OAEP for organisation keys, encrypted attachments and Send files. The SDK's own test vectors are part of `cargo test`.
- Keys and decrypted items wipe their memory when dropped (zeroize); locking drops the keys and the decrypted vault. Text shown in GTK widgets can't be wiped that way, which is why locking also closes every screen.
- On disk (`~/.local/share/vaultctrl`, mode 0600) everything is sealed with AES-256-GCM under a key kept in the keyring (gnome-keyring): the account (its keys still encrypted with your master key, as on the server), the tokens, the offline copy (still encrypted with the vault's keys) and the PIN- and fingerprint-wrapped keys. The settings file holds no secrets. Logging out deletes these sealed files and the key; if the app is stopped halfway, the next start finishes it before anything shows.
- No secrets are ever logged. The only network traffic is to your Bitwarden/Vaultwarden server, Have I Been Pwned (when you ask), and the icon service (when you turn it on).
- RSA decryption uses the `rsa` crate, which isn't constant-time (RUSTSEC-2023-0071). It only ever decrypts organisation keys from your own sync, on the phone, with no one able to time it from outside.

Found a security problem? Please don't open a public issue: [report it privately](https://github.com/VoidedKN0X/VaultCtrl-Linux/security/advisories/new). [SECURITY.md](SECURITY.md) says what counts, which versions get fixes and how releases are built and protected.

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

Building from source and testing: see [DEVELOPMENT.md](DEVELOPMENT.md).

## Support the project

VaultCtrl is free and open source. If it's useful to you, you can support development on [GitHub Sponsors](https://github.com/sponsors/VoidedKN0X). Bugs and ideas are welcome in the [issue tracker](https://github.com/VoidedKN0X/VaultCtrl-Linux/issues). Starring the repo helps too.

## The Ctrl series

Native apps for self-hosted services and everyday tools, all with the same design. Most of them exist for Android and for Linux phones (postmarketOS / Phosh). The Android apps install from their Releases page or the [CtrlF-Droid](https://github.com/VoidedKN0X/CtrlF-Droid) F-Droid repo, the Linux apps with apk from the [Ctrl apk repository](https://github.com/VoidedKN0X/ctrl-apk).

| App | What it's for | Android | Linux |
| --- | --- | --- | --- |
| AdCtrl | Control your AdGuard Home DNS server | [AdCtrl](https://github.com/VoidedKN0X/AdCtrl) | [AdCtrl-Linux](https://github.com/VoidedKN0X/AdCtrl-Linux) |
| ArrCtrl | Radarr, Sonarr, Prowlarr, Bazarr, qBittorrent, autobrr and Cleanuparr in one app | [ArrCtrl](https://github.com/VoidedKN0X/ArrCtrl) | [ArrCtrl-Linux](https://github.com/VoidedKN0X/ArrCtrl-Linux) |
| AskCtrl | Chat with Claude, OpenAI and your own AI servers, with your own keys | [AskCtrl](https://github.com/VoidedKN0X/AskCtrl) | [AskCtrl-Linux](https://github.com/VoidedKN0X/AskCtrl-Linux) |
| AuthCtrl | Offline two-factor authenticator with an encrypted vault | [AuthCtrl](https://github.com/VoidedKN0X/AuthCtrl) | [AuthCtrl-Linux](https://github.com/VoidedKN0X/AuthCtrl-Linux) |
| BeamCtrl | TV remote for phones with an IR blaster | [BeamCtrl](https://github.com/VoidedKN0X/BeamCtrl) | – |
| BinCtrl | Waste collection calendar for Belgium, with reminders | [BinCtrl](https://github.com/VoidedKN0X/BinCtrl) | [BinCtrl-Linux](https://github.com/VoidedKN0X/BinCtrl-Linux) |
| CallCtrl | Phone app: dialer, call history and in-call screen | [CallCtrl](https://github.com/VoidedKN0X/CallCtrl) | – |
| CameraCtrl | Private camera with RAW (DNG) on every lens | [CameraCtrl](https://github.com/VoidedKN0X/CameraCtrl) | [CameraCtrl-Linux](https://github.com/VoidedKN0X/CameraCtrl-Linux) |
| ChatCtrl | Matrix chat client for matrix.org and self-hosted Synapse | [ChatCtrl](https://github.com/VoidedKN0X/ChatCtrl) | [ChatCtrl-Linux](https://github.com/VoidedKN0X/ChatCtrl-Linux) |
| ClockCtrl | Alarms, timers, stopwatch and world clock | [ClockCtrl](https://github.com/VoidedKN0X/ClockCtrl) | [ClockCtrl-Linux](https://github.com/VoidedKN0X/ClockCtrl-Linux) |
| ContactCtrl | Contacts: browse, edit, import and export | [ContactCtrl](https://github.com/VoidedKN0X/ContactCtrl) | – |
| CordCtrl | Unofficial, native Discord client | [CordCtrl](https://github.com/VoidedKN0X/CordCtrl) | [CordCtrl-Linux](https://github.com/VoidedKN0X/CordCtrl-Linux) |
| CraftyCtrl | Manage Minecraft servers on Crafty Controller | [CraftyCtrl](https://github.com/VoidedKN0X/CraftyCtrl) | [CraftyCtrl-Linux](https://github.com/VoidedKN0X/CraftyCtrl-Linux) |
| DateCtrl | Calendar for the calendars on your phone and your accounts | [DateCtrl](https://github.com/VoidedKN0X/DateCtrl) | [DateCtrl-Linux](https://github.com/VoidedKN0X/DateCtrl-Linux) |
| DiagCtrl | Offline phone tests and reports | [DiagCtrl](https://github.com/VoidedKN0X/DiagCtrl) | – |
| DocCtrl | Private, offline viewer for PDFs, e-books and comics | [DocCtrl](https://github.com/VoidedKN0X/DocCtrl) | [DocCtrl-Linux](https://github.com/VoidedKN0X/DocCtrl-Linux) |
| FilesCtrl | File manager with NFS, SMB, SFTP, FTP and WebDAV | [FilesCtrl](https://github.com/VoidedKN0X/FilesCtrl) | [FilesCtrl-Linux](https://github.com/VoidedKN0X/FilesCtrl-Linux) |
| FluxCtrl | Native Fluxer chat client with voice and video calls | [FluxCtrl](https://github.com/VoidedKN0X/FluxCtrl) | [FluxCtrl-Linux](https://github.com/VoidedKN0X/FluxCtrl-Linux) |
| FrigateCtrl | Watch and review your Frigate NVR cameras | [FrigateCtrl](https://github.com/VoidedKN0X/FrigateCtrl) | [FrigateCtrl-Linux](https://github.com/VoidedKN0X/FrigateCtrl-Linux) |
| GalleryCtrl | Private, offline gallery with an encrypted vault | [GalleryCtrl](https://github.com/VoidedKN0X/GalleryCtrl) | [GalleryCtrl-Linux](https://github.com/VoidedKN0X/GalleryCtrl-Linux) |
| HomeCtrl | Native app for your Home Assistant | [HomeCtrl](https://github.com/VoidedKN0X/HomeCtrl) | [HomeCtrl-Linux](https://github.com/VoidedKN0X/HomeCtrl-Linux) |
| ImmichCtrl | Photos and backup for your Immich server | [ImmichCtrl](https://github.com/VoidedKN0X/ImmichCtrl) | [ImmichCtrl-Linux](https://github.com/VoidedKN0X/ImmichCtrl-Linux) |
| JellyCtrl | Movies, shows, music and Live TV from Jellyfin | [JellyCtrl](https://github.com/VoidedKN0X/JellyCtrl) | [JellyCtrl-Linux](https://github.com/VoidedKN0X/JellyCtrl-Linux) |
| LijnCtrl | Live De Lijn bus and tram departures | [LijnCtrl](https://github.com/VoidedKN0X/LijnCtrl) | [LijnCtrl-Linux](https://github.com/VoidedKN0X/LijnCtrl-Linux) |
| LinkCtrl | Connect your phone and computer (KDE Connect) | [LinkCtrl](https://github.com/VoidedKN0X/LinkCtrl) | [LinkCtrl-Linux](https://github.com/VoidedKN0X/LinkCtrl-Linux) |
| LumenCtrl | Private, offline photo and video editor | [LumenCtrl](https://github.com/VoidedKN0X/LumenCtrl) | [LumenCtrl-Linux](https://github.com/VoidedKN0X/LumenCtrl-Linux) |
| MailCtrl | Email for Gmail and Proton Mail | [MailCtrl](https://github.com/VoidedKN0X/MailCtrl) | [MailCtrl-Linux](https://github.com/VoidedKN0X/MailCtrl-Linux) |
| MapsCtrl | Private, offline maps and navigation | [MapsCtrl](https://github.com/VoidedKN0X/MapsCtrl) | [MapsCtrl-Linux](https://github.com/VoidedKN0X/MapsCtrl-Linux) |
| MemoCtrl | Notes on your Memos server | [MemoCtrl](https://github.com/VoidedKN0X/MemoCtrl) | [MemoCtrl-Linux](https://github.com/VoidedKN0X/MemoCtrl-Linux) |
| NaviCtrl | Music player for Navidrome servers | [NaviCtrl](https://github.com/VoidedKN0X/NaviCtrl) | [NaviCtrl-Linux](https://github.com/VoidedKN0X/NaviCtrl-Linux) |
| NtfyCtrl | Shared ntfy push service for the Ctrl apps, with topics and history | – | [NtfyCtrl-Linux](https://github.com/VoidedKN0X/NtfyCtrl-Linux) |
| PaperCtrl | Scan and browse documents on Paperless-ngx | [PaperCtrl](https://github.com/VoidedKN0X/PaperCtrl) | [PaperCtrl-Linux](https://github.com/VoidedKN0X/PaperCtrl-Linux) |
| PrintCtrl | Bambu Lab printers through Bambuddy, and Spoolman spools | [PrintCtrl](https://github.com/VoidedKN0X/PrintCtrl) | [PrintCtrl-Linux](https://github.com/VoidedKN0X/PrintCtrl-Linux) |
| ProxCtrl | Manage your Proxmox VE server | [ProxCtrl](https://github.com/VoidedKN0X/ProxCtrl) | [ProxCtrl-Linux](https://github.com/VoidedKN0X/ProxCtrl-Linux) |
| RecorderCtrl | Private, offline voice recorder | [RecorderCtrl](https://github.com/VoidedKN0X/RecorderCtrl) | [RecorderCtrl-Linux](https://github.com/VoidedKN0X/RecorderCtrl-Linux) |
| ReelCtrl | Video and music player for the files on your phone and network streams | [ReelCtrl](https://github.com/VoidedKN0X/ReelCtrl) | [ReelCtrl-Linux](https://github.com/VoidedKN0X/ReelCtrl-Linux) |
| RideCtrl | Offline maintenance, fuel and mod log for your vehicles | [RideCtrl](https://github.com/VoidedKN0X/RideCtrl) | [RideCtrl-Linux](https://github.com/VoidedKN0X/RideCtrl-Linux) |
| SeerrCtrl | Request movies and shows on Seerr / Jellyseerr | [SeerrCtrl](https://github.com/VoidedKN0X/SeerrCtrl) | [SeerrCtrl-Linux](https://github.com/VoidedKN0X/SeerrCtrl-Linux) |
| SendCtrl | Send files and text to nearby devices with LocalSend | [SendCtrl](https://github.com/VoidedKN0X/SendCtrl) | [SendCtrl-Linux](https://github.com/VoidedKN0X/SendCtrl-Linux) |
| ShutterCtrl | Remote control and photo transfer for Canon cameras | [ShutterCtrl](https://github.com/VoidedKN0X/ShutterCtrl) | – |
| SkyCtrl | Weather, air quality, pollen and warnings for your places | [SkyCtrl](https://github.com/VoidedKN0X/SkyCtrl) | [SkyCtrl-Linux](https://github.com/VoidedKN0X/SkyCtrl-Linux) |
| SoundCtrl | JBL headphones and speakers, without the account | [SoundCtrl](https://github.com/VoidedKN0X/SoundCtrl) | – |
| SumCtrl | Offline calculator, unit converter and work tools | [SumCtrl](https://github.com/VoidedKN0X/SumCtrl) | [SumCtrl-Linux](https://github.com/VoidedKN0X/SumCtrl-Linux) |
| SynapseCtrl | Administer your Matrix Synapse server | [SynapseCtrl](https://github.com/VoidedKN0X/SynapseCtrl) | [SynapseCtrl-Linux](https://github.com/VoidedKN0X/SynapseCtrl-Linux) |
| TalkCtrl | Cardo intercom settings, radio and updates | [TalkCtrl](https://github.com/VoidedKN0X/TalkCtrl) | – |
| TapoCtrl | Tapo plugs, bulbs and cameras on your home network | [TapoCtrl](https://github.com/VoidedKN0X/TapoCtrl) | [TapoCtrl-Linux](https://github.com/VoidedKN0X/TapoCtrl-Linux) |
| TextCtrl | Private SMS and MMS messaging | [TextCtrl](https://github.com/VoidedKN0X/TextCtrl) | – |
| TrueCtrl | Monitor and manage your TrueNAS server | [TrueCtrl](https://github.com/VoidedKN0X/TrueCtrl) | [TrueCtrl-Linux](https://github.com/VoidedKN0X/TrueCtrl-Linux) |
| TubeCtrl | YouTube without ads, with SponsorBlock, Return YouTube Dislike and DeArrow | [TubeCtrl](https://github.com/VoidedKN0X/TubeCtrl) | [TubeCtrl-Linux](https://github.com/VoidedKN0X/TubeCtrl-Linux) |
| **VaultCtrl** (this app) | Bitwarden and Vaultwarden password manager | [VaultCtrl](https://github.com/VoidedKN0X/VaultCtrl) | [VaultCtrl-Linux](https://github.com/VoidedKN0X/VaultCtrl-Linux) |
| WakeCtrl | Keep the screen awake, per app or while charging | [WakeCtrl](https://github.com/VoidedKN0X/WakeCtrl) | – |
| WrtCtrl | Manage your OpenWrt router | [WrtCtrl](https://github.com/VoidedKN0X/WrtCtrl) | [WrtCtrl-Linux](https://github.com/VoidedKN0X/WrtCtrl-Linux) |

## License

GPL-3.0-only (see LICENSE). The EFF long word list (`data/eff-large-wordlist.txt`) is by the Electronic Frontier Foundation, CC BY 3.0.

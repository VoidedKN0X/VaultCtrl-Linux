# VaultCtrl for Linux phones: development

Notes for building and testing VaultCtrl. For what the app does and how to install it, see README.md.

## Build

Cross-compiled on a PC, never on the phone:

```
scripts/make-sysroot.sh            # once: Alpine aarch64 sysroot with GTK and libadwaita
scripts/make-release.sh            # target/release-pkg/VaultCtrl-Linux-<version>-aarch64-alpine.tar.gz
PHONE=user@172.16.42.1 scripts/install-phone.sh
```

`cargo build` and `cargo test` on the PC for quick checks. `tests/vaultwarden.rs` runs the protocol against a real server (a local Vaultwarden on 127.0.0.1 with throwaway accounts) in phases: reading items made by the official Bitwarden CLI, writing every kind of item, attachment and Send that the CLI then reads, organisations and collections, Argon2id accounts, two-step login (authenticator and e-mail) and API keys with refresh tokens. Translations: `python3 -I scripts/i18n.py` builds `data/i18n/{nl,fr,de}.json` from `data/i18n/manual-*.json`. The app icon is drawn by `scripts/make-icon.py`.

Test hooks exist only in builds with the `testhooks` feature (`scripts/build-phone.sh --release --features testhooks`; release builds never have them). For checking screens: `VAULTCTRL_TEST=1` runs a separate instance (app id `com.vknxworks.VaultCtrl.Test`, its own folders and keyring items); `VAULTCTRL_TAB=vault|send|generator|settings`, `VAULTCTRL_PAGE=you|health|folders|codes|trash|quick|lock|item:<name>|edit:<name>|new:<type>|send:<name>|list:<type>|settings-end`; test instances also take `VAULTCTRL_TEST_LOGIN="https://server|e-mail|password"`, `VAULTCTRL_TEST_UNLOCK="password"` and `VAULTCTRL_TEST_KEYS_DIR=<dir>` (keys in files instead of the keyring, for headless checks).

Blur (blurbar.rs, shared by every Ctrl app) in test builds: `VAULTCTRL_TEST_FRAMES=<s>[,<s>]` scrolls the biggest list under the floating bar and prints frame times; `CTRL_BLUR=0` (no blur), `CTRL_BLUR_RADIUS=<dp>`, `CTRL_BLUR_DOWNSCALE=<n>`.

`VAULTCTRL_TEST_SOAK=<s>` steps through the screens every <s> seconds for long runs (memory, threads, file descriptors; `VAULTCTRL_TEST_SOAK_ONLY=a,b` for some of them) and `CTRL_TEST_RELEASE=1` reports whether each closed screen was freed (shared `src/ui/soak.rs` and `src/ui/release.rs`). `VAULTCTRL_TEST_FONT=1.25` (or `CTRL_FONT_SCALE=1.25`) makes the text as large as the phone's 1.25 text size and reports what sticks out of the window.

## Releases

Releases are built by GitHub Actions, not on the PC (`.github/workflows/ci.yml`): bump `version` in
`Cargo.toml`, write the release note as the commit message's body, push to main. The tests run first;
then `scripts/make-release.sh` builds the tarball natively on aarch64 in Alpine edge, and the release is
published with the tarball, its SHA-256 and a build attestation.

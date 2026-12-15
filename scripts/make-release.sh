#!/bin/sh
# Builds the phone release tarball: VaultCtrl-Linux-<version>-aarch64-alpine.tar.gz
# (vaultctrl, icon, desktop entry, LICENSE, install.sh).
set -eu
cd "$(dirname "$0")/.."
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
sh scripts/build-phone.sh --release --bin vaultctrl
R=target/release-pkg/VaultCtrl-Linux-$V-aarch64-alpine
rm -rf "$R"; mkdir -p "$R"
cp target/aarch64-unknown-linux-musl/release/vaultctrl "$R/"
cp data/com.vknxworks.VaultCtrl.desktop data/com.vknxworks.VaultCtrl.metainfo.xml data/icons/com.vknxworks.VaultCtrl.png LICENSE "$R/"
cp scripts/install.sh "$R/install.sh"
chmod +x "$R/install.sh" "$R/vaultctrl"
tar -czf "$R.tar.gz" -C target/release-pkg "$(basename "$R")"
sha256sum "$R.tar.gz" | sed 's# .*/#  #' > "$R.tar.gz.sha256"
echo "$R.tar.gz"

#!/bin/sh
# Installs VaultCtrl for you in ~/.local (no root). Run it in this folder:
#
#   sh install.sh             install or update
#   sh install.sh --remove    remove the app (your account and offline copy stay until you log out)
#
# Needs: gtk4.0 libadwaita gnome-keyring (fprintd for fingerprint unlock)
set -eu
cd "$(dirname "$0")"
A=~/.local/share/applications/com.vknxworks.VaultCtrl.desktop
case "${1:-}" in
--remove)
    rm -f ~/.local/bin/vaultctrl "$A" ~/.local/share/icons/hicolor/256x256/apps/com.vknxworks.VaultCtrl.png
    update-desktop-database -q ~/.local/share/applications 2>/dev/null || true
    echo "VaultCtrl removed. Its data stays in ~/.local/share/vaultctrl until you delete it (log out first to remove it cleanly)."
    exit 0 ;;
esac
mkdir -p ~/.local/bin ~/.local/share/applications ~/.local/share/icons/hicolor/256x256/apps
install -m 755 "$PWD/vaultctrl" ~/.local/bin/vaultctrl.new && mv ~/.local/bin/vaultctrl.new ~/.local/bin/vaultctrl
sed "s#^Exec=vaultctrl#Exec=$HOME/.local/bin/vaultctrl#" "$PWD/com.vknxworks.VaultCtrl.desktop" > "$A"
install -m 644 "$PWD/com.vknxworks.VaultCtrl.png" ~/.local/share/icons/hicolor/256x256/apps/
gtk4-update-icon-cache -q -t -f ~/.local/share/icons/hicolor 2>/dev/null || true
update-desktop-database -q ~/.local/share/applications 2>/dev/null || true
echo "VaultCtrl installed. Open it from the app grid; long-press it for Quick search."

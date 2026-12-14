#!/bin/sh
# Build VaultCtrl for the phone here, then install it into the phone user's ~/.local with the
# release's install.sh (no root). Doesn't stop a VaultCtrl that's running.
#   PHONE=user@172.16.42.1 scripts/install-phone.sh
set -eu
cd "$(dirname "$0")/.."
PHONE="${PHONE:-user@172.16.42.1}"
SSH_OPTS="${SSH_OPTS:-}"
T=$(sh scripts/make-release.sh | tail -1)
cat "$T" | ssh $SSH_OPTS "$PHONE" 'set -e; d=$(mktemp -d); tar -xzf - -C "$d"; sh "$d"/VaultCtrl-Linux-*/install.sh; rm -rf "$d"'

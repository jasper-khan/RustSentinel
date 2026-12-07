#!/usr/bin/env bash
# Install or upgrade rustsentinel from the GitHub release, then run the systemd service.
#
# usage: curl -fsSL https://raw.githubusercontent.com/jasper-khan/RustSentinel/main/scripts/install.sh | sudo bash
#
# The existing /etc/rustsentinel/config.toml and /var/lib/rustsentinel are never overwritten:
# a second run upgrades the binary and unit and keeps the site's configuration and bans.
set -euo pipefail

REPO="jasper-khan/RustSentinel"
VERSION="1.1.1"
case "$(uname -m)" in
    x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
    aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
    *) echo "install: unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
NAME="rustsentinel-$VERSION-$TARGET"
BASE="https://github.com/$REPO/releases/download/v$VERSION"
BIN="/usr/local/sbin/rustsentinel"
UNIT="/etc/systemd/system/rustsentinel.service"
CONFIG_DIR="/etc/rustsentinel"
DOC_DIR="/usr/local/share/doc/rustsentinel"

die() { echo "install: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: curl -fsSL https://raw.githubusercontent.com/$REPO/main/scripts/install.sh | sudo bash"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -qO "$2" "$1"; }
else
    die "curl or wget is required"
fi

# The daemon's only engine is nftables. Install it on Debian/Ubuntu when absent.
if ! command -v nft >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables
    else
        die "nftables is not installed; install it and rerun"
    fi
fi

work=$(mktemp -d)
trap 'rm -f "$work/$NAME.tar.gz" "$work/SHA256SUMS"; rmdir "$work" 2>/dev/null || true' EXIT

echo "== download rustsentinel $VERSION =="
fetch "$BASE/SHA256SUMS" "$work/SHA256SUMS"
fetch "$BASE/$NAME.tar.gz" "$work/$NAME.tar.gz"
expected=$(awk -v f="$NAME.tar.gz" '$2 == f { print $1 }' "$work/SHA256SUMS")
[ -n "$expected" ] || die "SHA256SUMS does not list $NAME.tar.gz"
actual=$(sha256sum "$work/$NAME.tar.gz" | awk '{ print $1 }')
[ "$expected" = "$actual" ] || die "checksum mismatch for $NAME.tar.gz"
echo "sha256 $actual"
tar xzf "$work/$NAME.tar.gz" -C "$work"
pkg="$work/$NAME"
[ -x "$pkg/rustsentinel" ] || die "the archive does not contain the binary"
"$pkg/rustsentinel" --version | grep -qx "rustsentinel $VERSION" || die "unexpected binary version"

if [ -f "$CONFIG_DIR/config.toml" ]; then
    # Validate the site's configuration with the new binary before stopping anything.
    "$pkg/rustsentinel" check -c "$CONFIG_DIR/config.toml" >/dev/null ||
        die "the existing $CONFIG_DIR/config.toml does not pass check; nothing was changed"
else
    install -d -m 0755 "$CONFIG_DIR"
    install -m 0644 "$pkg/example.toml" "$CONFIG_DIR/config.toml"
    echo "== installed the example configuration at $CONFIG_DIR/config.toml =="
fi
install -m 0644 "$pkg/example.toml" "$CONFIG_DIR/example.toml"

if ! id rustsentinel >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin rustsentinel
fi

install -d -m 0755 "$DOC_DIR"
install -m 0644 "$pkg/README.md" "$pkg/CHANGELOG.md" "$pkg/example.toml" "$DOC_DIR/"

systemctl stop rustsentinel 2>/dev/null || true
install -D -m 0755 "$pkg/rustsentinel" "$BIN"
install -D -m 0644 "$pkg/rustsentinel.service" "$UNIT"
systemctl daemon-reload
systemctl enable --now rustsentinel

# Wait for the control socket: systemd reports "active" before the daemon has built
# the kernel table and opened the socket.
for _ in $(seq 1 50); do
    "$BIN" status 2>/dev/null | grep -q '^daemon=running' && break
    sleep 0.2
done
if ! systemctl is-active --quiet rustsentinel || ! "$BIN" status 2>/dev/null | grep -q '^daemon=running'; then
    journalctl -u rustsentinel -n 30 --no-pager || true
    die "rustsentinel did not stay running"
fi

if ! systemctl list-unit-files ssh.service --no-legend 2>/dev/null | grep -q .; then
    echo "warning: ssh.service was not found; edit $CONFIG_DIR/config.toml to name this host's SSH unit" >&2
fi

"$BIN" status || true
echo
echo "rustsentinel $VERSION is installed and running."
echo "  config: $CONFIG_DIR/config.toml"
echo "  status: $BIN status"
echo "  logs:   journalctl -u rustsentinel -f"

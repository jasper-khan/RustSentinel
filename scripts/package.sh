#!/usr/bin/env bash
# Build and package one release tarball, then refresh SHA256SUMS.
#
# usage: scripts/package.sh
# output: dist/rustsentinel-<version>-<host-target>.tar.gz and dist/SHA256SUMS
#
# The tarball is byte-reproducible for the same binary: sorted entries, zero mtimes,
# root ownership and gzip without its own timestamp.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

TARGET="${TARGET:-x86_64-unknown-linux-musl}"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
NAME="rustsentinel-$VERSION-$TARGET"
DIST="$ROOT/dist"
TARBALL="$DIST/$NAME.tar.gz"

echo "== check and build $NAME =="
cargo fmt --check
cargo test --quiet --locked --target "$TARGET"
cargo clippy --quiet --locked --all-targets -- -D warnings
cargo build --quiet --locked --release --target "$TARGET"

echo "== stage the package =="
STAGE="$DIST/$NAME"
mkdir -p "$STAGE"
install -m 0755 "target/$TARGET/release/rustsentinel" "$STAGE/rustsentinel"
install -m 0644 deploy/rustsentinel.service "$STAGE/rustsentinel.service"
install -m 0644 configs/example.toml "$STAGE/example.toml"
install -m 0644 README.md "$STAGE/README.md"
install -m 0644 CHANGELOG.md "$STAGE/CHANGELOG.md"

echo "== archive =="
tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -C "$DIST" -cf - "$NAME" | gzip -n >"$TARBALL"
(cd "$DIST" && sha256sum rustsentinel-*.tar.gz >SHA256SUMS)
(cd "$DIST" && sha256sum -c SHA256SUMS)

echo "== record =="
"$STAGE/rustsentinel" --version
printf 'package=%s\nbytes=%s\nsha256=%s\n' "$NAME.tar.gz" "$(stat -c%s "$TARBALL")" "$(sha256sum "$TARBALL" | cut -d' ' -f1)"
tar -tzf "$TARBALL"

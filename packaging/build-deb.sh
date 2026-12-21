#!/usr/bin/env bash
# Build a .deb without cargo-deb: cargo build --release first, then run this.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
ARCH=$(dpkg --print-architecture)
PKG="routerpassview_${VERSION}_${ARCH}"
ROOT="target/debian/${PKG}"
rm -rf "$ROOT"
mkdir -p "$ROOT/DEBIAN" "$ROOT/usr/bin" \
  "$ROOT/usr/share/applications" \
  "$ROOT/usr/share/icons/hicolor/512x512/apps" \
  "$ROOT/usr/share/icons/hicolor/256x256/apps" \
  "$ROOT/usr/share/icons/hicolor/128x128/apps" \
  "$ROOT/usr/share/doc/routerpassview"
install -m755 target/release/routerpassview target/release/routerpassview-gui "$ROOT/usr/bin/"
install -m644 assets/routerpassview.desktop "$ROOT/usr/share/applications/"
install -m644 assets/icon-512.png "$ROOT/usr/share/icons/hicolor/512x512/apps/routerpassview.png"
install -m644 assets/icon-256.png "$ROOT/usr/share/icons/hicolor/256x256/apps/routerpassview.png"
install -m644 assets/icon-128.png "$ROOT/usr/share/icons/hicolor/128x128/apps/routerpassview.png"
install -m644 README.md CHANGELOG.md BUILDING.md LICENSE NOTICE "$ROOT/usr/share/doc/routerpassview/"
cat > "$ROOT/DEBIAN/control" <<CONTROL
Package: routerpassview
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Muhammad Hamza Mushtaq (mhmdeve)
Homepage: https://github.com/mhmdeve/routerpassview-rust
Description: Recover credentials from your own router config backup
 Clean-room Rust GUI + CLI that detects, decompresses (gzip/zlib,
 ZTE chunked config.bin, OpenWrt/MikroTik/ASUS/DD-WRT and more),
 optionally decrypts with a user-supplied key, and extracts
 usernames, passwords, SSIDs and keys from router configuration
 backup files. Fully offline. Apache-2.0.
CONTROL
find "$ROOT" -type d -exec chmod 755 {} +
dpkg-deb --build --root-owner-group "$ROOT" "target/debian/${PKG}.deb"
echo "Built target/debian/${PKG}.deb"

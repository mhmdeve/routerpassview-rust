# RouterPassView (Rust)

<p align="center"><img src="assets/icon-256.png" width="128" alt="RouterPassView icon"></p>

**Developed by Muhammad Hamza Mushtaq ([mhmdeve](https://github.com/mhmdeve))**

A clean-room Rust rewrite of the classic router-config-backup password
viewer idea, written for education and for recovering credentials from
**your own** router's configuration backup file.

Unlike the original Windows-only utility, this is a cross-platform CLI
(Linux / macOS / Windows) with no GUI dependencies, no embedded vendor
keys, and no network access. Decryption uses a key **you** supply.

## What it does

1. **Detect** the backup format (gzip, zlib, XML, JSON, NVRAM
   `key=value`, known router-family markers, high-entropy encrypted
   binary) and report size / entropy / printable ratio.
2. **Decrypt** (optional) with your key: AES-128/192/256 or DES,
   CBC or ECB, PKCS#7 padding. A vendor header can be skipped with
   `--offset`.
3. **Decompress** gzip/zlib payloads — before and/or after decryption,
   including a gzip stream embedded after a header.
4. **Extract** credential-like fields (admin user/password, PPPoE /
   PPTP / L2TP accounts, SSID, WPA/WEP keys, RADIUS, VoIP/SIP, ...)
   from `key=value`, XML, or JSON-shaped configs, and print them as a
   table, JSON, or CSV.

## Usage

```bash
cargo build --release

# Desktop GUI (egui): open / drag-and-drop a backup, enter key if needed,
# search, copy values, export CSV/JSON. Dark theme, settings remembered
# (key/IV are never saved).
./target/release/routerpassview-gui [backup-file]

# CLI only (no GUI dependencies):
cargo build --release --no-default-features

# What kind of file is this?
./target/release/routerpassview info backup.bin

# Plain / compressed config
./target/release/routerpassview extract backup.cfg
./target/release/routerpassview extract backup.bin --format json

# Encrypted config (key/IV in hex, e.g. from your router's documentation)
./target/release/routerpassview extract backup.bin \
    --algo aes256-cbc --key <64 hex chars> --iv <32 hex chars>

# Skip a vendor header, show every field
./target/release/routerpassview extract backup.bin --offset 256 --all

# Dump the decrypted/decompressed payload as text
./target/release/routerpassview raw backup.bin --algo des-cbc --key <hex> --iv <hex>
```

## Design

```
src/
  detect.rs    magic-byte / marker format detection, entropy
  crypto.rs    AES/DES CBC+ECB decryption with a user-supplied key
  pipeline.rs  header-skip -> decrypt -> decompress orchestration
  extract.rs   key=value / XML / JSON field extraction
  main.rs      CLI (info / extract / raw)
tests/
  basic.rs     synthetic NVRAM, XML, gzip and AES-256-CBC fixtures
```

## Roadmap

- [x] Vendor format profiles: ZTE config.bin (chunked-zlib DM XML, verified on a real GM220-S backup), MikroTik .backup/.rsc,
      OpenWrt sysupgrade tar.gz (UCI), ASUS HDR1, DD-WRT, Broadcom
      psitree, TR-181, Huawei XML, FRITZ!Box export, ZIP and
      base64-wrapped configs (containers unwrapped automatically;
      `routerpassview profiles` lists them, `info` shows the match)
- [x] Desktop GUI (egui): category filters (Wi-Fi / Admin / PPPoE / VoIP), search, hide/copy/copy-all, CSV/JSON export, About dialog, app icon
- [ ] `Router File Information` view: algorithm / offset / compression

## Legal / ethical note

Use this only on configuration backups of routers you own or are
authorized to administer. This project contains no vendor decryption
keys and does not bypass any protection: if a backup is encrypted, you
must supply the key yourself.

## License

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
Copyright 2026 Muhammad Hamza Mushtaq (mhmdeve).

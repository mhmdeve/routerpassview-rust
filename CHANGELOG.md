# Changelog

## v1.0.0 (first release)
- Professional app icon (assets/icon-512.png) and window icon.
- GUI UX: category filters (Wi-Fi, Admin/Accounts, Internet/PPPoE,
  VoIP/SIP, Other), visible/total field count, Copy all, nicer empty
  state, file name in header, About dialog.
- Developer credit in GUI footer/About, README, and NOTICE.
- Apache-2.0 license metadata.

## v0.4.0
- ZTE config.bin support: magic/signature detection, chunked-zlib
  decompression, DM name/val extraction. Verified on a real
  ZTE GM220-S backup.

## v0.3.0
- Vendor format profiles: ZTE, MikroTik .backup/.rsc, OpenWrt
  sysupgrade tar.gz (UCI), ASUS HDR1, DD-WRT, Broadcom psitree,
  TR-181, Huawei XML, FRITZ!Box, ZIP, base64 containers.

## v0.2.0
- egui desktop GUI: open/drag-drop, decrypt panel (key never saved),
  search, sort, hide values, copy, CSV/JSON export, raw payload tab.

## v0.1.0
- CLI: info / extract / raw, AES/DES decryption with user-supplied
  key, gzip/zlib decompression, table/JSON/CSV output.

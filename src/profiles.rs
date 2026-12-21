//! Vendor format profiles.
//!
//! A profile describes how a vendor's config backup is *structured*
//! (magic bytes, container, compression, suggested algorithm) so the
//! pipeline can unwrap it. Profiles contain no vendor keys: when a
//! backup is encrypted, the user supplies the key.
//!
//! Container unwrapping implemented here:
//! - OpenWrt sysupgrade archives (tar.gz with `etc/config/*` UCI files)
//! - ZIP containers holding config files
//! - MikroTik RouterOS `.backup` (plain) embedded `.dat`/`.idx` entries
//! - Base64-wrapped configs

use std::io::Read;

#[derive(Debug, Clone)]
pub struct ProfileMatch {
    pub id: &'static str,
    pub vendor: &'static str,
    pub name: &'static str,
    pub notes: &'static str,
    /// Suggested `--algo` value when the payload is encrypted.
    pub suggested_algo: Option<&'static str>,
}

pub struct Profile {
    pub id: &'static str,
    pub vendor: &'static str,
    pub name: &'static str,
    pub notes: &'static str,
    pub suggested_algo: Option<&'static str>,
}

pub const PROFILES: &[Profile] = &[
    Profile {
        id: "zte-config-bin",
        vendor: "ZTE",
        name: "ZTE config.bin (ZXHN/ZXV10/F-series)",
        notes: "Model signature in header, chunked zlib payload; payload types: \
                0=zlib, 1=zlib+CRC, 2=AES-128-ECB, 3=AES-256-CBC (IV=key), \
                4=AES-256-CBC (separate IV). Key is device/model specific: supply it yourself.",
        suggested_algo: Some("aes128-ecb"),
    },
    Profile {
        id: "mikrotik-backup",
        vendor: "MikroTik",
        name: "RouterOS .backup",
        notes: "Magic 88 AC A1 B1 (plain) or EF A8 91 72 (password-encrypted). \
                Plain backups embed .dat/.idx entry pairs, extracted automatically.",
        suggested_algo: None,
    },
    Profile {
        id: "mikrotik-rsc",
        vendor: "MikroTik",
        name: "RouterOS .rsc export",
        notes: "Plain-text command export; password=/secret= fields are extracted.",
        suggested_algo: None,
    },
    Profile {
        id: "openwrt-sysupgrade",
        vendor: "OpenWrt",
        name: "OpenWrt sysupgrade backup (tar.gz)",
        notes: "gzip tar archive; etc/config/* UCI files are extracted automatically.",
        suggested_algo: None,
    },
    Profile {
        id: "asus-hdr1",
        vendor: "ASUS",
        name: "ASUS settings backup (HDR1)",
        notes: "HDR1 header followed by NVRAM key=value data.",
        suggested_algo: None,
    },
    Profile {
        id: "ddwrt-nvrambak",
        vendor: "DD-WRT",
        name: "DD-WRT nvrambak.bin",
        notes: "Binary NVRAM dump with DD-WRT marker; key=value strings extracted.",
        suggested_algo: None,
    },
    Profile {
        id: "broadcom-psitree",
        vendor: "Broadcom",
        name: "Broadcom psitree XML",
        notes: "XML config used by many Broadcom-based ISP routers.",
        suggested_algo: None,
    },
    Profile {
        id: "tr181-xml",
        vendor: "TR-064/TR-181",
        name: "TR-181 XML config",
        notes: "InternetGatewayDevice XML; some values may be individually encrypted.",
        suggested_algo: None,
    },
    Profile {
        id: "huawei-xml",
        vendor: "Huawei",
        name: "Huawei HG config XML",
        notes: "XML with X_HW_* tags; password values are often individually encrypted.",
        suggested_algo: None,
    },
    Profile {
        id: "fritzbox-export",
        vendor: "AVM",
        name: "FRITZ!Box configuration export",
        notes: "Text export with section markers; secret values may be encrypted.",
        suggested_algo: None,
    },
    Profile {
        id: "zip-container",
        vendor: "Generic",
        name: "ZIP container",
        notes: "Config files inside a ZIP archive are extracted automatically.",
        suggested_algo: None,
    },
    Profile {
        id: "base64-wrapped",
        vendor: "Generic",
        name: "Base64-wrapped config",
        notes: "Whole config encoded as base64 text; decoded automatically.",
        suggested_algo: None,
    },
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn profile(id: &str) -> ProfileMatch {
    let p = PROFILES.iter().find(|p| p.id == id).expect("known profile");
    ProfileMatch {
        id: p.id,
        vendor: p.vendor,
        name: p.name,
        notes: p.notes,
        suggested_algo: p.suggested_algo,
    }
}

/// Identify the vendor profile for a backup file, if any.
pub fn detect_profile(data: &[u8]) -> Option<ProfileMatch> {
    let head = &data[..data.len().min(4096)];
    if data.starts_with(&[0x88, 0xac, 0xa1, 0xb1]) || data.starts_with(&[0xef, 0xa8, 0x91, 0x72]) {
        return Some(profile("mikrotik-backup"));
    }
    if data.starts_with(b"HDR1") {
        return Some(profile("asus-hdr1"));
    }
    if data.starts_with(b"PK\x03\x04") {
        return Some(profile("zip-container"));
    }
    if crate::detect::is_gzip(data) {
        // Peek inside: OpenWrt archives contain etc/config/ paths.
        if let Ok(inner) = gunzip(data) {
            if contains(&inner, b"etc/config/") {
                return Some(profile("openwrt-sysupgrade"));
            }
        }
        return None;
    }
    if contains(head, b"FRITZ!Box") && contains(head, b"CONFIGURATION EXPORT") {
        return Some(profile("fritzbox-export"));
    }
    if contains(data, b"<psitree>") {
        return Some(profile("broadcom-psitree"));
    }
    if contains(data, b"<InternetGatewayDevice") {
        return Some(profile("tr181-xml"));
    }
    if contains(data, b"X_HW_") || contains(head, b"<HwXML") {
        return Some(profile("huawei-xml"));
    }
    if contains(head, b"DD-WRT") {
        return Some(profile("ddwrt-nvrambak"));
    }
    // ZTE: config.bin magic, or model signature in a binary header.
    if is_zte_config(data)
        || ((contains(head, b"ZXHN") || contains(head, b"ZXV10") || contains(head, b"ZTE"))
            && crate::entropy(data) > 6.5)
    {
        return Some(profile("zte-config-bin"));
    }
    if (contains(head, b"/interface") || contains(head, b"/ip ") || contains(head, b"/system"))
        && (contains(data, b"password=") || contains(data, b"secret="))
    {
        return Some(profile("mikrotik-rsc"));
    }
    if looks_like_base64(data) {
        return Some(profile("base64-wrapped"));
    }
    None
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut d = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    d.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

// ---------- Base64 ----------

pub fn looks_like_base64(data: &[u8]) -> bool {
    let text: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    text.len() >= 64
        && text.len().is_multiple_of(4)
        && text
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

pub fn base64_decode(data: &[u8]) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let text: Vec<u8> = data
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !text.len().is_multiple_of(4) || text.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    for chunk in text.as_chunks::<4>().0 {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        let mut acc: u32 = 0;
        for &b in chunk {
            acc = (acc << 6) | if b == b'=' { 0 } else { val(b)? };
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

// ---------- TAR (OpenWrt) ----------

/// Extract `etc/config/*` (and other text) files from a tar archive,
/// concatenated with filename headers for context.
pub fn extract_tar_configs(tar: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut found = false;
    while off + 512 <= tar.len() {
        let block = &tar[off..off + 512];
        if block.iter().all(|&b| b == 0) {
            break;
        }
        let name = cstr(&block[0..100]);
        let prefix = cstr(&block[345..500]);
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        let size_str = cstr(&block[124..136]);
        let size = usize::from_str_radix(size_str.trim(), 8).unwrap_or(0);
        let typeflag = block[156];
        let data_start = off + 512;
        if data_start + size > tar.len() {
            break;
        }
        if (typeflag == b'0' || typeflag == 0) && size > 0 {
            let content = &tar[data_start..data_start + size];
            let interesting = full.contains("etc/config/")
                || full.ends_with(".conf")
                || full.ends_with(".xml")
                || full.ends_with(".txt");
            if interesting {
                found = true;
                out.extend_from_slice(format!("\n# --- {} ---\n", full).as_bytes());
                out.extend_from_slice(content);
            }
        }
        off = data_start + size.div_ceil(512) * 512;
    }
    found.then_some(out)
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

// ---------- ZIP ----------

/// Extract stored/deflated entries from a ZIP archive (local headers).
pub fn extract_zip_configs(zip: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut found = false;
    while off + 30 <= zip.len() && &zip[off..off + 4] == b"PK\x03\x04" {
        let method = u16::from_le_bytes([zip[off + 8], zip[off + 9]]);
        let comp_size = u32::from_le_bytes(zip[off + 18..off + 22].try_into().ok()?) as usize;
        let name_len = u16::from_le_bytes([zip[off + 26], zip[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([zip[off + 28], zip[off + 29]]) as usize;
        let name_start = off + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start + comp_size > zip.len() {
            break;
        }
        let name = String::from_utf8_lossy(&zip[name_start..name_start + name_len]).to_string();
        let comp = &zip[data_start..data_start + comp_size];
        let content = match method {
            0 => Some(comp.to_vec()),
            8 => {
                let mut d = flate2::read::DeflateDecoder::new(comp);
                let mut v = Vec::new();
                d.read_to_end(&mut v).ok().map(|_| v)
            }
            _ => None,
        };
        if let Some(content) = content {
            if !name.ends_with('/') {
                found = true;
                out.extend_from_slice(format!("\n# --- {} ---\n", name).as_bytes());
                out.extend_from_slice(&content);
            }
        }
        off = data_start + comp_size;
    }
    found.then_some(out)
}

// ---------- MikroTik .backup ----------

/// Parse a plain RouterOS backup: magic, then entries of
/// (name_len, idx_len, data_len) u32 LE + name + idx + data.
pub fn extract_mikrotik_backup(data: &[u8]) -> Option<Vec<u8>> {
    if !data.starts_with(&[0x88, 0xac, 0xa1, 0xb1]) {
        return None;
    }
    let mut out = Vec::new();
    let mut off = 4usize;
    let mut found = false;
    while off + 12 <= data.len() {
        let rd = |o: usize| u32::from_le_bytes(data[o..o + 4].try_into().unwrap()) as usize;
        let (name_len, idx_len, data_len) = (rd(off), rd(off + 4), rd(off + 8));
        off += 12;
        if name_len > 512 || off + name_len + idx_len + data_len > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[off..off + name_len]).to_string();
        let content = &data[off + name_len + idx_len..off + name_len + idx_len + data_len];
        found = true;
        out.extend_from_slice(format!("\n# --- {} ---\n", name).as_bytes());
        out.extend_from_slice(content);
        out.push(b'\n');
        off += name_len + idx_len + data_len;
    }
    found.then_some(out)
}

/// Try to unwrap a known container. Returns (bytes, description).
/// ZTE config.bin magic: 99 99 99 99 44 44 44 44 55 55 55 55 AA AA AA AA
pub fn is_zte_config(data: &[u8]) -> bool {
    data.starts_with(&[
        0x99, 0x99, 0x99, 0x99, 0x44, 0x44, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0xaa, 0xaa, 0xaa,
        0xaa,
    ])
}

/// Model signature from the ZTE sign header (04 03 02 01 ... len + name),
/// e.g. "GM220-S" or "ZXHN H298N".
pub fn zte_signature(data: &[u8]) -> Option<String> {
    let head = &data[..data.len().min(1024)];
    let pos = head
        .windows(4)
        .position(|w| w == [0x04, 0x03, 0x02, 0x01])?;
    // After the magic: 4 zero bytes, then a big-endian length, then name.
    let len_off = pos + 8;
    if len_off + 4 > head.len() {
        return None;
    }
    let len = u32::from_be_bytes(head[len_off..len_off + 4].try_into().ok()?) as usize;
    if len == 0 || len > 64 || len_off + 4 + len > head.len() {
        return None;
    }
    let name = &head[len_off + 4..len_off + 4 + len];
    if name.iter().all(|&b| (0x20..0x7f).contains(&b)) {
        Some(String::from_utf8_lossy(name).to_string())
    } else {
        None
    }
}

/// ZTE payloads are a sequence of zlib chunks (64 KiB decompressed each)
/// separated by 12-byte chunk headers. Some models encrypt the chunks
/// (AES); those will not contain plain zlib streams and return None.
pub fn extract_zte_chunks(data: &[u8]) -> Option<Vec<u8>> {
    if !is_zte_config(data) {
        return None;
    }
    let mut out = Vec::new();
    let mut search_from = 0usize;
    let mut chunks = 0usize;
    while search_from + 2 <= data.len() {
        // Find next zlib header (0x78 0x01/0x5e/0x9c/0xda).
        let rel = data[search_from..]
            .windows(2)
            .position(|w| w[0] == 0x78 && matches!(w[1], 0x01 | 0x5e | 0x9c | 0xda))?;
        let start = search_from + rel;
        if chunks > 0 && rel > 64 {
            break; // gap too large: not a chunk sequence
        }
        let mut decomp = flate2::Decompress::new(true);
        let mut buf = Vec::with_capacity(65536);
        match decomp.decompress_vec(&data[start..], &mut buf, flate2::FlushDecompress::Finish) {
            Ok(flate2::Status::StreamEnd) if !buf.is_empty() => {
                let consumed = decomp.total_in() as usize;
                out.extend_from_slice(&buf);
                chunks += 1;
                search_from = start + consumed;
            }
            _ => {
                if chunks == 0 {
                    // False zlib header inside header area; keep scanning.
                    search_from = start + 2;
                    if search_from > 4096 {
                        return None;
                    }
                    continue;
                }
                break;
            }
        }
    }
    (chunks > 0 && !out.is_empty()).then_some(out)
}

pub fn unwrap_container(data: &[u8]) -> Option<(Vec<u8>, String)> {
    if is_zte_config(data) {
        let sig = zte_signature(data).unwrap_or_else(|| "unknown model".to_string());
        return extract_zte_chunks(data).map(|b| {
            (
                b,
                format!("ZTE config.bin ({}) chunked zlib decompressed", sig),
            )
        });
    }
    if data.starts_with(&[0x88, 0xac, 0xa1, 0xb1]) {
        return extract_mikrotik_backup(data)
            .map(|b| (b, "MikroTik .backup entries extracted".to_string()));
    }
    if data.starts_with(b"PK\x03\x04") {
        return extract_zip_configs(data).map(|b| (b, "ZIP entries extracted".to_string()));
    }
    if crate::detect::is_gzip(data) {
        if let Ok(inner) = gunzip(data) {
            if let Some(cfgs) = extract_tar_configs(&inner) {
                return Some((cfgs, "OpenWrt tar.gz config files extracted".to_string()));
            }
        }
    }
    if looks_like_base64(data) {
        if let Some(decoded) = base64_decode(data) {
            // Only accept if it decodes to something config-like.
            if crate::entropy(&decoded) < 7.5 || crate::detect::is_gzip(&decoded) {
                return Some((decoded, "base64 decoded".to_string()));
            }
        }
    }
    None
}

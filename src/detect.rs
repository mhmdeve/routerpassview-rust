//! Format detection by magic bytes and content markers.

use crate::entropy;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    Gzip,
    Zlib,
    Xml,
    Json,
    KeyValueText,
    /// Known router-family marker found in the payload.
    RouterMarker(&'static str),
    /// Printable text, unknown structure.
    Text,
    /// High-entropy binary: probably encrypted with an unknown scheme.
    EncryptedBinary,
    Binary,
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Format::Gzip => write!(f, "gzip compressed"),
            Format::Zlib => write!(f, "zlib/deflate compressed"),
            Format::Xml => write!(f, "XML"),
            Format::Json => write!(f, "JSON"),
            Format::KeyValueText => write!(f, "key=value text"),
            Format::RouterMarker(name) => write!(f, "router config ({})", name),
            Format::Text => write!(f, "plain text"),
            Format::EncryptedBinary => write!(f, "encrypted/unknown binary (high entropy)"),
            Format::Binary => write!(f, "binary"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FileInfo {
    pub size: usize,
    pub format: Format,
    pub entropy: f64,
    pub printable_ratio: f64,
    /// Offset where a gzip/zlib stream starts, if found after a header.
    pub compressed_offset: Option<usize>,
}

/// Markers that identify router config families. These are file-format
/// signatures visible in the backups themselves, used only to label the
/// file and pick a parser.
const MARKERS: &[(&[u8], &str)] = &[
    (b"DD-WRT", "DD-WRT NVRAM"),
    (b"<psitree>", "Broadcom psitree XML"),
    (b"SDMP-CONFIG", "SDMP config"),
    (b"et1macaddr=", "Broadcom NVRAM"),
    (b"wan_hwaddr=", "NVRAM key=value"),
    (b"http_passwd", "NVRAM key=value"),
    (b"pppoe_username", "NVRAM key=value"),
    (b"autoexec.net", "ZyXEL autoexec"),
    (b"<InternetGatewayDevice", "TR-064/TR-181 XML"),
    (b"X_ZTE-COM", "ZTE XML"),
    (b"<Config>", "generic XML config"),
];

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn is_gzip(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x1f && data[1] == 0x8b && data[2] == 0x08
}

pub fn is_zlib(data: &[u8]) -> bool {
    // CMF/FLG: deflate, 32K window, check bits make (CMF*256+FLG) % 31 == 0.
    data.len() >= 2
        && (data[0] & 0x0f) == 0x08
        && (((data[0] as u16) << 8) | data[1] as u16).is_multiple_of(31)
}

/// Find a gzip stream that starts after a vendor header.
pub fn find_gzip_offset(data: &[u8]) -> Option<usize> {
    data.windows(3)
        .position(|w| w[0] == 0x1f && w[1] == 0x8b && w[2] == 0x08)
}

pub fn detect(data: &[u8]) -> FileInfo {
    let printable = data
        .iter()
        .filter(|&&b| (0x20..0x7f).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
        .count();
    let printable_ratio = if data.is_empty() {
        0.0
    } else {
        printable as f64 / data.len() as f64
    };
    let ent = entropy(data);
    let compressed_offset = find_gzip_offset(data).filter(|&o| o > 0);

    let format = if is_gzip(data) {
        Format::Gzip
    } else if is_zlib(data) {
        Format::Zlib
    } else if let Some((_, name)) = MARKERS.iter().find(|(m, _)| contains(data, m)) {
        Format::RouterMarker(name)
    } else {
        let head: Vec<u8> = data
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .take(64)
            .collect();
        if head.starts_with(b"<?xml") || head.starts_with(b"<") && contains(data, b"</") {
            Format::Xml
        } else if head.starts_with(b"{") || head.starts_with(b"[") {
            Format::Json
        } else if printable_ratio > 0.9 && contains(data, b"=") {
            Format::KeyValueText
        } else if printable_ratio > 0.9 {
            Format::Text
        } else if ent > 7.5 {
            Format::EncryptedBinary
        } else {
            Format::Binary
        }
    };

    FileInfo {
        size: data.len(),
        format,
        entropy: ent,
        printable_ratio,
        compressed_offset,
    }
}

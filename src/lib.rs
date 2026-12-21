//! RouterPassView (Rust, clean-room rewrite).
//!
//! Reads a router configuration backup file that *you* own, detects its
//! format, optionally decrypts it with a key *you* supply, decompresses
//! gzip/zlib payloads, and extracts credential-like fields
//! (usernames, passwords, SSIDs, WPA keys, PPPoE/PPTP/L2TP settings...).
//!
//! No vendor keys are embedded and no network access is performed.
//! This is an educational / own-device recovery tool.

pub mod crypto;
pub mod detect;
pub mod extract;
pub mod pipeline;
pub mod profiles;

pub use crypto::{decrypt, Algo};
pub use detect::{detect, FileInfo, Format};
pub use extract::{extract_entries, Entry};
pub use pipeline::{process, Options, Processed};
pub use profiles::{detect_profile, ProfileMatch, PROFILES};

/// Decode bytes to text: UTF-8 (lossy), UTF-16LE/BE when a BOM or a
/// strong NUL pattern is present, otherwise Latin-1 so no byte is lost.
pub fn bytes_to_text(data: &[u8]) -> String {
    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if data.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = data[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    // Heuristic UTF-16LE without BOM: many NULs in odd positions.
    if data.len() >= 64 {
        let sample = &data[..data.len().min(1024)];
        let odd_nuls = sample
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|&&b| b == 0)
            .count();
        let even_nuls = sample.iter().step_by(2).filter(|&&b| b == 0).count();
        if odd_nuls > sample.len() / 8 && even_nuls == 0 {
            let units: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }
    match std::str::from_utf8(data) {
        Ok(s) => s.to_string(),
        Err(_) => data.iter().map(|&b| b as char).collect(),
    }
}

/// Shannon entropy in bits/byte (0.0 - 8.0). High entropy (>7.5) usually
/// means encrypted or compressed data.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let s = s.strip_prefix("0x").unwrap_or(&s);
    if !s.len().is_multiple_of(2) {
        return Err("hex string must have an even number of digits".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("invalid hex at {}", i)))
        .collect()
}

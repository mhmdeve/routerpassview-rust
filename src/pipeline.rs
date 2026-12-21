//! Processing pipeline: [skip header] -> [decrypt] -> [decompress] -> text.
//!
//! Decompression is attempted both before and after decryption because
//! vendors do it in both orders (compress-then-encrypt is common, but
//! some encrypt a plain config that itself contains a gzip member).

use crate::crypto::{decrypt, Algo};
use crate::detect::{detect, find_gzip_offset, is_gzip, is_zlib, FileInfo};
use std::io::Read;

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub algo: Option<Algo>,
    pub key: Vec<u8>,
    pub iv: Vec<u8>,
    /// Skip this many header bytes before decrypting/decompressing.
    pub offset: usize,
}

#[derive(Debug)]
pub struct Processed {
    pub info: FileInfo,
    /// Final payload bytes after decrypt/decompress steps.
    pub data: Vec<u8>,
    /// Human-readable log of what was done, in order.
    pub steps: Vec<String>,
}

fn gunzip(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut d = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    d.read_to_end(&mut out)
        .map_err(|e| format!("gzip decompress failed: {}", e))?;
    Ok(out)
}

fn unzlib(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut d = flate2::read::ZlibDecoder::new(data);
    let mut out = Vec::new();
    d.read_to_end(&mut out)
        .map_err(|e| format!("zlib decompress failed: {}", e))?;
    Ok(out)
}

fn try_decompress(data: &[u8], steps: &mut Vec<String>) -> Vec<u8> {
    if is_gzip(data) {
        match gunzip(data) {
            Ok(out) => {
                steps.push(format!(
                    "gzip decompressed {} -> {} bytes",
                    data.len(),
                    out.len()
                ));
                return out;
            }
            Err(e) => steps.push(e),
        }
    } else if is_zlib(data) {
        match unzlib(data) {
            Ok(out) => {
                steps.push(format!(
                    "zlib decompressed {} -> {} bytes",
                    data.len(),
                    out.len()
                ));
                return out;
            }
            Err(e) => steps.push(e),
        }
    } else if let Some(off) = find_gzip_offset(data) {
        if off > 0 {
            if let Ok(out) = gunzip(&data[off..]) {
                steps.push(format!(
                    "gzip stream at offset {} decompressed {} -> {} bytes",
                    off,
                    data.len() - off,
                    out.len()
                ));
                return out;
            }
        }
    }
    data.to_vec()
}

pub fn process(data: &[u8], opts: &Options) -> Result<Processed, String> {
    let info = detect(data);
    let mut steps = Vec::new();
    let mut cur = if opts.offset > 0 {
        if opts.offset >= data.len() {
            return Err(format!(
                "offset {} is beyond end of file ({} bytes)",
                opts.offset,
                data.len()
            ));
        }
        steps.push(format!("skipped {} header bytes", opts.offset));
        data[opts.offset..].to_vec()
    } else {
        data.to_vec()
    };

    // Unwrap known containers (base64, ZIP, OpenWrt tar.gz, MikroTik
    // .backup), possibly nested, before/after decompression.
    for _ in 0..3 {
        match crate::profiles::unwrap_container(&cur) {
            Some((unwrapped, desc)) => {
                steps.push(desc);
                cur = unwrapped;
            }
            None => break,
        }
    }

    if opts.algo.is_none() {
        cur = try_decompress(&cur, &mut steps);
    }

    if let Some(algo) = opts.algo {
        // Some backups wrap the ciphertext in gzip; unwrap first if so.
        cur = try_decompress(&cur, &mut steps);
        let plain = decrypt(algo, &opts.key, &opts.iv, &cur)?;
        steps.push(format!(
            "decrypted {:?} {} -> {} bytes",
            algo,
            cur.len(),
            plain.len()
        ));
        cur = plain;
        cur = try_decompress(&cur, &mut steps);
        if let Some((unwrapped, desc)) = crate::profiles::unwrap_container(&cur) {
            steps.push(desc);
            cur = unwrapped;
        }
    }

    Ok(Processed {
        info,
        data: cur,
        steps,
    })
}

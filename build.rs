//! Materialise icon PNGs from their base64 text form.
//! (Binary assets are kept as .b64 in the repo; the real PNGs are
//! generated here so packaging tools like cargo-deb find them.)

use std::path::Path;

fn b64_decode(text: &str) -> Vec<u8> {
    fn val(b: u8) -> u32 {
        match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    }
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 4 {
            break;
        }
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        let mut acc: u32 = 0;
        for &b in chunk {
            acc = (acc << 6) | if b == b'=' { 0 } else { val(b) };
        }
        out.push((acc >> 16) as u8);
        if pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if pad < 1 {
            out.push(acc as u8);
        }
    }
    out
}

fn main() {
    let assets = Path::new("assets");
    for name in [
        "icon-512.png",
        "icon-256.png",
        "icon-128.png",
        "icon-64.png",
    ] {
        let b64_path = assets.join(format!("{}.b64", name));
        println!("cargo:rerun-if-changed={}", b64_path.display());
        if let Ok(text) = std::fs::read_to_string(&b64_path) {
            let bytes = b64_decode(&text);
            if !bytes.is_empty() {
                let _ = std::fs::write(assets.join(name), bytes);
            }
        }
    }
}

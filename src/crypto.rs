//! Decryption with a user-supplied key (no embedded vendor keys).
//!
//! Supported: AES-128/192/256 and DES, CBC or ECB mode, PKCS#7 padding
//! (with a no-padding fallback for raw block-aligned payloads).

use aes::{Aes128, Aes192, Aes256};
use cipher::block_padding::Pkcs7;
use cipher::{BlockDecryptMut, KeyInit, KeyIvInit};
use des::Des;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    Aes128Ecb,
    Aes192Ecb,
    Aes256Ecb,
    DesCbc,
    DesEcb,
}

impl Algo {
    pub fn parse(s: &str) -> Result<Algo, String> {
        Ok(match s.to_ascii_lowercase().replace('_', "-").as_str() {
            "aes128-cbc" | "aes-128-cbc" => Algo::Aes128Cbc,
            "aes192-cbc" | "aes-192-cbc" => Algo::Aes192Cbc,
            "aes256-cbc" | "aes-256-cbc" => Algo::Aes256Cbc,
            "aes128-ecb" | "aes-128-ecb" => Algo::Aes128Ecb,
            "aes192-ecb" | "aes-192-ecb" => Algo::Aes192Ecb,
            "aes256-ecb" | "aes-256-ecb" => Algo::Aes256Ecb,
            "des-cbc" => Algo::DesCbc,
            "des-ecb" => Algo::DesEcb,
            other => return Err(format!("unknown algorithm: {}", other)),
        })
    }

    pub fn key_len(&self) -> usize {
        match self {
            Algo::Aes128Cbc | Algo::Aes128Ecb => 16,
            Algo::Aes192Cbc | Algo::Aes192Ecb => 24,
            Algo::Aes256Cbc | Algo::Aes256Ecb => 32,
            Algo::DesCbc | Algo::DesEcb => 8,
        }
    }

    pub fn iv_len(&self) -> usize {
        match self {
            Algo::Aes128Cbc | Algo::Aes192Cbc | Algo::Aes256Cbc => 16,
            Algo::DesCbc => 8,
            _ => 0,
        }
    }
}

fn check(key: &[u8], iv: &[u8], algo: Algo) -> Result<(), String> {
    if key.len() != algo.key_len() {
        return Err(format!(
            "key must be {} bytes ({} hex chars), got {} bytes",
            algo.key_len(),
            algo.key_len() * 2,
            key.len()
        ));
    }
    if iv.len() != algo.iv_len() {
        return Err(format!(
            "IV must be {} bytes ({} hex chars), got {} bytes",
            algo.iv_len(),
            algo.iv_len() * 2,
            iv.len()
        ));
    }
    Ok(())
}

macro_rules! cbc_decrypt {
    ($cipher:ty, $key:expr, $iv:expr, $data:expr) => {{
        let dec = cbc::Decryptor::<$cipher>::new($key.into(), $iv.into());
        dec.decrypt_padded_vec_mut::<Pkcs7>($data)
            .map_err(|e| format!("decryption failed (wrong key/IV or padding): {}", e))
    }};
}

macro_rules! ecb_decrypt {
    ($cipher:ty, $key:expr, $data:expr) => {{
        let dec = ecb::Decryptor::<$cipher>::new($key.into());
        dec.decrypt_padded_vec_mut::<Pkcs7>($data)
            .map_err(|e| format!("decryption failed (wrong key or padding): {}", e))
    }};
}

pub fn decrypt(algo: Algo, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    check(key, iv, algo)?;
    let block = if matches!(algo, Algo::DesCbc | Algo::DesEcb) {
        8
    } else {
        16
    };
    if data.is_empty() || !data.len().is_multiple_of(block) {
        return Err(format!(
            "ciphertext length {} is not a multiple of the {}-byte block size",
            data.len(),
            block
        ));
    }
    match algo {
        Algo::Aes128Cbc => cbc_decrypt!(Aes128, key, iv, data),
        Algo::Aes192Cbc => cbc_decrypt!(Aes192, key, iv, data),
        Algo::Aes256Cbc => cbc_decrypt!(Aes256, key, iv, data),
        Algo::Aes128Ecb => ecb_decrypt!(Aes128, key, data),
        Algo::Aes192Ecb => ecb_decrypt!(Aes192, key, data),
        Algo::Aes256Ecb => ecb_decrypt!(Aes256, key, data),
        Algo::DesCbc => cbc_decrypt!(Des, key, iv, data),
        Algo::DesEcb => ecb_decrypt!(Des, key, data),
    }
}

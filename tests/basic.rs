use routerpassview::{detect, extract_entries, process, Algo, Format, Options};
use std::io::Write;

const NVRAM: &[u8] = b"http_username=admin\nhttp_passwd=secret123\npppoe_username=user@isp\npppoe_passwd=pppoepass\nwl0_ssid=MyWiFi\nwl0_wpa_psk=wifipass42\nfirmware_version=1.2.3\n";

#[test]
fn extracts_nvram_credentials() {
    let entries = extract_entries(NVRAM, true);
    let get = |k: &str| {
        entries
            .iter()
            .find(|e| e.key == k)
            .map(|e| e.value.as_str())
    };
    assert_eq!(get("http_passwd"), Some("secret123"));
    assert_eq!(get("pppoe_username"), Some("user@isp"));
    assert_eq!(get("wl0_wpa_psk"), Some("wifipass42"));
    // Non-credential field filtered out.
    assert_eq!(get("firmware_version"), None);
}

#[test]
fn extracts_xml_credentials() {
    let xml = br#"<?xml version="1.0"?><Config><Admin><UserName>root</UserName><Password>toor</Password></Admin><WLAN SSID="HomeNet" WPAPSK="hunter2"/></Config>"#;
    let entries = extract_entries(xml, true);
    let vals: Vec<&str> = entries.iter().map(|e| e.value.as_str()).collect();
    assert!(vals.contains(&"root"), "{:?}", entries);
    assert!(vals.contains(&"toor"), "{:?}", entries);
    assert!(vals.contains(&"hunter2"), "{:?}", entries);
}

#[test]
fn detects_and_decompresses_gzip() {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(NVRAM).unwrap();
    let gz = enc.finish().unwrap();
    assert_eq!(detect(&gz).format, Format::Gzip);
    let processed = process(&gz, &Options::default()).unwrap();
    assert_eq!(processed.data, NVRAM);
}

#[test]
fn aes256_cbc_round_trip_with_user_key() {
    use cipher::block_padding::Pkcs7;
    use cipher::{BlockEncryptMut, KeyIvInit};
    let key = [0x2bu8; 32];
    let iv = [0x07u8; 16];
    let cipher = cbc::Encryptor::<aes::Aes256>::new(&key.into(), &iv.into());
    let ct = cipher.encrypt_padded_vec_mut::<Pkcs7>(NVRAM);

    let opts = Options {
        algo: Some(Algo::Aes256Cbc),
        key: key.to_vec(),
        iv: iv.to_vec(),
        offset: 0,
    };
    let processed = process(&ct, &opts).unwrap();
    assert_eq!(processed.data, NVRAM);
    let entries = extract_entries(&processed.data, true);
    assert!(entries
        .iter()
        .any(|e| e.key == "http_passwd" && e.value == "secret123"));
}

#[test]
fn wrong_key_fails_cleanly() {
    let opts = Options {
        algo: Some(Algo::Aes128Cbc),
        key: vec![0u8; 16],
        iv: vec![0u8; 16],
        offset: 0,
    };
    // 32 bytes of zeros decrypt to something without valid PKCS#7 padding
    // for this key, or at worst garbage -- it must not panic.
    let _ = process(&[0u8; 32], &opts);
    // Bad key length is a hard error.
    let bad = Options {
        key: vec![0u8; 5],
        ..opts
    };
    assert!(process(&[0u8; 32], &bad).is_err());
}

#[test]
fn header_offset_is_skipped() {
    let mut data = b"VENDORHDR!".to_vec();
    data.extend_from_slice(NVRAM);
    let opts = Options {
        offset: 10,
        ..Default::default()
    };
    let processed = process(&data, &opts).unwrap();
    assert_eq!(processed.data, NVRAM);
}

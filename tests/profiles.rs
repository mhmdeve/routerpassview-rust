use routerpassview::{detect_profile, extract_entries, process, Options};
use std::io::Write;

fn tar_entry(name: &str, content: &[u8]) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    block[..name.len()].copy_from_slice(name.as_bytes());
    let size = format!("{:011o}\0", content.len());
    block[124..124 + size.len()].copy_from_slice(size.as_bytes());
    block[156] = b'0';
    block[257..262].copy_from_slice(b"ustar");
    let mut out = block;
    out.extend_from_slice(content);
    let pad = (512 - content.len() % 512) % 512;
    out.extend(vec![0u8; pad]);
    out
}

#[test]
fn openwrt_tar_gz_uci_extraction() {
    let wireless = b"config wifi-iface 'default_radio0'\n\toption ssid 'HomeNet'\n\toption key 'wifipass42'\n\toption encryption 'psk2'\n";
    let mut tar = tar_entry("etc/config/wireless", wireless);
    tar.extend(tar_entry(
        "etc/config/network",
        b"config interface 'wan'\n\toption username 'user@isp'\n\toption password 'pppoepass'\n",
    ));
    tar.extend(vec![0u8; 1024]);
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&tar).unwrap();
    let gz = enc.finish().unwrap();

    assert_eq!(detect_profile(&gz).unwrap().id, "openwrt-sysupgrade");
    let processed = process(&gz, &Options::default()).unwrap();
    let entries = extract_entries(&processed.data, true);
    let vals: Vec<&str> = entries.iter().map(|e| e.value.as_str()).collect();
    assert!(vals.contains(&"HomeNet"), "{:?}", entries);
    assert!(vals.contains(&"wifipass42"), "{:?}", entries);
    assert!(vals.contains(&"pppoepass"), "{:?}", entries);
}

#[test]
fn zip_container_extraction() {
    // Minimal stored ZIP with one entry.
    let name = b"config.cfg";
    let content = b"http_passwd=secret123\nwl0_ssid=MyWiFi\n";
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // ver, flags, method=stored, time, date
    zip.extend_from_slice(&[0; 4]); // crc (not checked)
    zip.extend_from_slice(&(content.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(content.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(content);

    assert_eq!(detect_profile(&zip).unwrap().id, "zip-container");
    let processed = process(&zip, &Options::default()).unwrap();
    let entries = extract_entries(&processed.data, true);
    assert!(entries
        .iter()
        .any(|e| e.key == "http_passwd" && e.value == "secret123"));
}

#[test]
fn mikrotik_backup_and_rsc() {
    let name = b"user.dat";
    let idx = b"\x01\x02";
    let data = b"name=admin password=secret123 group=full";
    let mut backup = vec![0x88, 0xac, 0xa1, 0xb1];
    for len in [name.len(), idx.len(), data.len()] {
        backup.extend_from_slice(&(len as u32).to_le_bytes());
    }
    backup.extend_from_slice(name);
    backup.extend_from_slice(idx);
    backup.extend_from_slice(data);

    assert_eq!(detect_profile(&backup).unwrap().id, "mikrotik-backup");
    let processed = process(&backup, &Options::default()).unwrap();
    let entries = extract_entries(&processed.data, true);
    assert!(
        entries.iter().any(|e| e.value == "secret123"),
        "{:?}",
        entries
    );

    let rsc = b"/interface wireless\nset [ find default-name=wlan1 ] ssid=HomeNet\n/interface wireless security-profiles\nset [ find default=yes ] wpa2-pre-shared-key=wifipass42\n/user\nadd name=admin password=secret123 group=full\n";
    assert_eq!(detect_profile(rsc).unwrap().id, "mikrotik-rsc");
    let entries = extract_entries(rsc, true);
    assert!(
        entries.iter().any(|e| e.value == "wifipass42"),
        "{:?}",
        entries
    );
    assert!(
        entries.iter().any(|e| e.value == "secret123"),
        "{:?}",
        entries
    );
}

#[test]
fn base64_wrapped_config() {
    // base64 of "http_username=admin\nhttp_passwd=secret123\nwl0_wpa_psk=wifipass42\n" x2
    let plain = b"http_username=admin\nhttp_passwd=secret123\nwl0_wpa_psk=wifipass42\n".repeat(2);
    let b64 = base64_encode(&plain);
    assert_eq!(detect_profile(b64.as_bytes()).unwrap().id, "base64-wrapped");
    let processed = process(b64.as_bytes(), &Options::default()).unwrap();
    let entries = extract_entries(&processed.data, true);
    assert!(entries
        .iter()
        .any(|e| e.key == "http_passwd" && e.value == "secret123"));
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn profile_detection_markers() {
    assert_eq!(
        detect_profile(b"HDR1\x00\x00\x00\x00http_passwd=x")
            .unwrap()
            .id,
        "asus-hdr1"
    );
    let fritz = b"**** FRITZ!Box 7590 CONFIGURATION EXPORT\nPassword=secret\n";
    assert_eq!(detect_profile(fritz).unwrap().id, "fritzbox-export");
    let psitree = b"<?xml?><psitree><X_BROADCOM_COM_LoginCfg><AdminPassword>secret</AdminPassword></X_BROADCOM_COM_LoginCfg></psitree>";
    assert_eq!(detect_profile(psitree).unwrap().id, "broadcom-psitree");
    // ZTE: signature + high-entropy binary payload.
    let mut zte = b"ZXHN H298N\x00\x00\x00\x00\x00\x00".to_vec();
    let mut x: u32 = 0x12345678;
    for _ in 0..4096 {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        zte.push((x >> 24) as u8);
    }
    let p = detect_profile(&zte).unwrap();
    assert_eq!(p.id, "zte-config-bin");
    assert_eq!(p.suggested_algo, Some("aes128-ecb"));
}

#[test]
fn zte_config_bin_chunked_zlib_dm_xml() {
    // Synthetic ZTE config.bin: magic + sign header + chunked zlib DM XML.
    let xml = b"<DB>\n<Tbl name=\"WLAN\" RowCount=\"1\">\n<Row No=\"0\">\n<DM name=\"ESSID\" val=\"HomeNet\"/>\n<DM name=\"KeyPassphrase\" val=\"wifipass42\"/>\n</Row>\n</Tbl>\n</DB>\n";
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(xml).unwrap();
    let chunk = enc.finish().unwrap();

    let mut data = vec![
        0x99, 0x99, 0x99, 0x99, 0x44, 0x44, 0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0xaa, 0xaa, 0xaa,
        0xaa,
    ];
    data.extend(vec![0u8; 112]); // header padding to 0x80
    data.extend_from_slice(&[0x04, 0x03, 0x02, 0x01, 0, 0, 0, 0]);
    data.extend_from_slice(&7u32.to_be_bytes());
    data.extend_from_slice(b"GM220-S");
    data.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
    data.extend(vec![0u8; 32]); // encryption header area
    data.extend_from_slice(&chunk);

    assert_eq!(detect_profile(&data).unwrap().id, "zte-config-bin");
    assert_eq!(
        routerpassview::profiles::zte_signature(&data).as_deref(),
        Some("GM220-S")
    );
    let processed = process(&data, &Options::default()).unwrap();
    assert_eq!(processed.data, xml);
    let entries = extract_entries(&processed.data, true);
    assert!(entries
        .iter()
        .any(|e| e.key == "ESSID" && e.value == "HomeNet"));
    assert!(entries
        .iter()
        .any(|e| e.key == "KeyPassphrase" && e.value == "wifipass42"));
}

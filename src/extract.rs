//! Extract credential-like fields from decrypted config text.
//!
//! Handles the three shapes router backups use after decryption:
//! `key=value` (NVRAM), XML tags, and JSON-ish `"key": "value"` pairs.
//! Also scans printable strings inside binary payloads for `key=value`.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: String,
}

/// Substrings (lowercase) that mark a key as interesting.
const INTERESTING: &[&str] = &[
    "pass",
    "passwd",
    "pwd",
    "user",
    "login",
    "admin",
    "ssid",
    "wpa",
    "wep",
    "wifi",
    "wireless",
    "key",
    "secret",
    "pppoe",
    "pppoa",
    "pptp",
    "l2tp",
    "radius",
    "account",
    "credential",
    "auth",
    "psk",
    "pin",
    "voip",
    "sip",
];

pub fn is_interesting(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    INTERESTING.iter().any(|w| k.contains(w))
}

fn clean(s: &str) -> String {
    s.trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | ';' | ','))
        .trim()
        .to_string()
}

fn push(out: &mut Vec<Entry>, key: &str, value: &str) {
    let key = clean(key);
    let value = clean(value);
    if key.is_empty() || key.len() > 128 || value.len() > 512 {
        return;
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
    {
        return;
    }
    let e = Entry { key, value };
    if !out.contains(&e) {
        out.push(e);
    }
}

fn extract_kv_line(line: &str, out: &mut Vec<Entry>) {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
        return;
    }
    if let Some(eq) = line.find('=') {
        let (k, v) = line.split_at(eq);
        // NVRAM values may contain '='; keep the rest intact.
        push(out, k, &v[1..]);
    }
}

fn extract_xml(text: &str, out: &mut Vec<Entry>) {
    // <Tag>value</Tag> and <Tag attr="value"/> shapes, no XML crate needed.
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let Some(gt_rel) = text[i..].find('>') else {
            break;
        };
        let inside = &text[i + 1..i + gt_rel];
        if inside.starts_with('/') || inside.starts_with('?') || inside.starts_with('!') {
            i += gt_rel + 1;
            continue;
        }
        let tag = inside
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        // ZTE DM style: <DM name="KeyPassphrase" val="..."/>
        if let (Some(n), Some(v)) = (attr_value(inside, "name"), attr_value(inside, "val")) {
            push(out, &n, &v);
        }
        // Attributes: name="value"
        let mut rest = inside;
        while let Some(eq) = rest.find('=') {
            let name: String = rest[..eq]
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            let after = rest[eq + 1..].trim_start();
            if let Some(stripped) = after.strip_prefix('"') {
                if let Some(end) = stripped.find('"') {
                    if !name.is_empty() {
                        push(out, &format!("{}.{}", tag, name), &stripped[..end]);
                    }
                    rest = &stripped[end + 1..];
                    continue;
                }
            }
            break;
        }
        // Element text: <Tag>value</Tag>
        let after_tag = i + gt_rel + 1;
        if !inside.ends_with('/') {
            if let Some(lt_rel) = text[after_tag..].find('<') {
                let value = &text[after_tag..after_tag + lt_rel];
                if !value.trim().is_empty() {
                    push(out, tag, value);
                }
            }
        }
        i = after_tag;
    }
}

fn extract_jsonish(text: &str, out: &mut Vec<Entry>) {
    // "key": "value" and "key": 123 pairs.
    let mut rest = text;
    while let Some(q1) = rest.find('"') {
        let Some(q2_rel) = rest[q1 + 1..].find('"') else {
            break;
        };
        let key = &rest[q1 + 1..q1 + 1 + q2_rel];
        let after = rest[q1 + 1 + q2_rel + 1..].trim_start();
        if let Some(after_colon) = after.strip_prefix(':') {
            let v = after_colon.trim_start();
            if let Some(stripped) = v.strip_prefix('"') {
                if let Some(end) = stripped.find('"') {
                    push(out, key, &stripped[..end]);
                    rest = &stripped[end + 1..];
                    continue;
                }
            } else {
                let end = v.find([',', '}', ']', '\n']).unwrap_or(v.len());
                push(out, key, &v[..end]);
                rest = &v[end..];
                continue;
            }
        }
        rest = &rest[q1 + 1 + q2_rel + 1..];
    }
}

/// Printable-string scan for binary payloads: finds `key=value` runs.
fn extract_from_binary(data: &[u8], out: &mut Vec<Entry>) {
    let mut cur = String::new();
    for &b in data.iter().chain(std::iter::once(&0)) {
        if (0x20..0x7f).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= 5 && cur.contains('=') {
                for part in cur.split([';', '\t']) {
                    extract_kv_line(part, out);
                }
            }
            cur.clear();
        }
    }
}

/// Extract entries from processed bytes. When `interesting_only` is set,
/// only credential-like keys are returned.
pub fn extract_entries(data: &[u8], interesting_only: bool) -> Vec<Entry> {
    let text = crate::bytes_to_text(data);
    let mut out = Vec::new();
    for line in text.lines() {
        extract_kv_line(line, &mut out);
    }
    extract_uci(&text, &mut out);
    extract_rsc(&text, &mut out);
    extract_xml(&text, &mut out);
    extract_jsonish(&text, &mut out);
    if out.is_empty() {
        extract_from_binary(data, &mut out);
    }
    if interesting_only {
        out.retain(|e| is_interesting(&e.key));
    }
    out
}

/// OpenWrt UCI: `config wifi-iface 'x'` sections with `option key 'value'`.
fn extract_uci(text: &str, out: &mut Vec<Entry>) {
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            section = rest.split_whitespace().next().unwrap_or("").to_string();
        } else if let Some(rest) = line.strip_prefix("option ") {
            let mut parts = rest.splitn(2, char::is_whitespace);
            if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
                let full = if section.is_empty() {
                    key.to_string()
                } else {
                    format!("{}.{}", section, key)
                };
                push(out, &full, value);
            }
        }
    }
}

/// MikroTik .rsc: `key=value` tokens inside command lines.
fn extract_rsc(text: &str, out: &mut Vec<Entry>) {
    for line in text.lines() {
        if !line.contains('=') {
            continue;
        }
        for token in line.split_whitespace() {
            if let Some(eq) = token.find('=') {
                let (k, v) = token.split_at(eq);
                if is_interesting(k) {
                    push(out, k, &v[1..]);
                }
            }
        }
    }
}

fn attr_value(tag_inside: &str, attr: &str) -> Option<String> {
    let pat = format!("{}=\"", attr);
    let start = tag_inside.find(&pat)? + pat.len();
    let end = tag_inside[start..].find('"')? + start;
    Some(tag_inside[start..end].to_string())
}

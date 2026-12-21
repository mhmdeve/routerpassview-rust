//! RouterPassView (Rust) CLI.
//!
//! Usage:
//!   routerpassview info <file>
//!   routerpassview extract <file> [--all] [--format table|json|csv]
//!                                 [--algo aes256-cbc --key HEX --iv HEX]
//!                                 [--offset N]
//!   routerpassview raw <file> [decrypt options]   (print decrypted text)

use routerpassview::{
    bytes_to_text, detect, detect_profile, extract_entries, hex_decode, process, Algo, Options,
    PROFILES,
};
use std::process::ExitCode;

fn usage() -> &'static str {
    "RouterPassView (Rust) - view credentials in your own router config backup\n\
     \n\
     USAGE:\n\
     \x20 routerpassview info <file>\n\
     \x20 routerpassview profiles\n\
     \x20 routerpassview extract <file> [options]\n\
     \x20 routerpassview raw <file> [options]\n\
     \n\
     OPTIONS:\n\
     \x20 --all                 show all fields, not only credential-like ones\n\
     \x20 --format <fmt>        table (default), json, csv\n\
     \x20 --algo <algo>         aes128-cbc, aes192-cbc, aes256-cbc,\n\
     \x20                       aes128-ecb, aes192-ecb, aes256-ecb, des-cbc, des-ecb\n\
     \x20 --key <hex>           decryption key (hex)\n\
     \x20 --iv <hex>            initialization vector (hex, CBC modes)\n\
     \x20 --offset <n>          skip n header bytes before decrypt/decompress\n\
     \n\
     Only use this on router backups you own."
}

struct Args {
    cmd: String,
    file: String,
    all: bool,
    format: String,
    opts: Options,
}

fn parse_args() -> Result<Args, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv[0] == "-h" || argv[0] == "--help" {
        return Err(usage().to_string());
    }
    let cmd = argv[0].clone();
    if !matches!(cmd.as_str(), "info" | "extract" | "raw" | "profiles") {
        return Err(format!("unknown command: {}\n\n{}", cmd, usage()));
    }
    let mut file = String::new();
    let mut all = false;
    let mut format = "table".to_string();
    let mut opts = Options::default();
    let mut i = 1;
    while i < argv.len() {
        let a = &argv[i];
        let mut next = |name: &str| -> Result<String, String> {
            i += 1;
            argv.get(i)
                .cloned()
                .ok_or_else(|| format!("{} needs a value", name))
        };
        match a.as_str() {
            "--all" => all = true,
            "--format" => format = next("--format")?,
            "--algo" => opts.algo = Some(Algo::parse(&next("--algo")?)?),
            "--key" => opts.key = hex_decode(&next("--key")?)?,
            "--iv" => opts.iv = hex_decode(&next("--iv")?)?,
            "--offset" => {
                opts.offset = next("--offset")?
                    .parse()
                    .map_err(|_| "offset must be a number".to_string())?
            }
            _ if a.starts_with('-') => return Err(format!("unknown option: {}", a)),
            _ => {
                if file.is_empty() {
                    file = a.clone();
                } else {
                    return Err(format!("unexpected argument: {}", a));
                }
            }
        }
        i += 1;
    }
    if file.is_empty() && cmd != "profiles" {
        return Err(format!("no file given\n\n{}", usage()));
    }
    Ok(Args {
        cmd,
        file,
        all,
        format,
        opts,
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    if args.cmd == "profiles" {
        for p in PROFILES {
            println!("{} [{}] {}", p.id, p.vendor, p.name);
            println!("    {}", p.notes);
            if let Some(a) = p.suggested_algo {
                println!("    suggested --algo {}", a);
            }
        }
        return Ok(());
    }
    let data =
        std::fs::read(&args.file).map_err(|e| format!("cannot read {}: {}", args.file, e))?;

    if args.cmd == "info" {
        let info = detect(&data);
        println!("File:              {}", args.file);
        println!("Size:              {} bytes", info.size);
        println!("Format:            {}", info.format);
        println!("Entropy:           {:.2} bits/byte", info.entropy);
        println!("Printable ratio:   {:.1}%", info.printable_ratio * 100.0);
        if let Some(p) = detect_profile(&data) {
            println!("Profile:           {} ({})", p.name, p.vendor);
            println!("Profile notes:     {}", p.notes);
            if let Some(a) = p.suggested_algo {
                println!("Suggested algo:    {}", a);
            }
        }
        if let Some(off) = info.compressed_offset {
            println!("Gzip stream at:    offset {}", off);
        }
        return Ok(());
    }

    let processed = process(&data, &args.opts)?;
    for step in &processed.steps {
        eprintln!("[*] {}", step);
    }

    if args.cmd == "raw" {
        print!("{}", bytes_to_text(&processed.data));
        return Ok(());
    }

    let entries = extract_entries(&processed.data, !args.all);
    if entries.is_empty() {
        eprintln!(
            "No {}fields found. Detected format: {}. \
             If the file is encrypted, supply --algo/--key/--iv; \
             try --all or the raw command to inspect the payload.",
            if args.all { "" } else { "credential-like " },
            processed.info.format
        );
        return Ok(());
    }

    match args.format.as_str() {
        "json" => {
            println!("[");
            for (i, e) in entries.iter().enumerate() {
                let comma = if i + 1 < entries.len() { "," } else { "" };
                println!(
                    "  {{\"key\": \"{}\", \"value\": \"{}\"}}{}",
                    json_escape(&e.key),
                    json_escape(&e.value),
                    comma
                );
            }
            println!("]");
        }
        "csv" => {
            println!("key,value");
            for e in &entries {
                println!("{},{}", csv_escape(&e.key), csv_escape(&e.value));
            }
        }
        "table" => {
            let width = entries.iter().map(|e| e.key.len()).max().unwrap_or(0);
            for e in &entries {
                println!("{:<width$}  {}", e.key, e.value, width = width);
            }
            eprintln!("[*] {} field(s)", entries.len());
        }
        other => return Err(format!("unknown format: {} (table|json|csv)", other)),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{}", e);
            ExitCode::FAILURE
        }
    }
}

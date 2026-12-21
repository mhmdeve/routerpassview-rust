//! RouterPassView (Rust) desktop GUI — egui/eframe.
//!
//! Open or drag-and-drop your own router config backup, optionally enter
//! a decryption key, and view / copy / export the extracted fields.
//! The key is kept in memory only and is never saved.

use eframe::egui;
use routerpassview::{bytes_to_text, extract_entries, hex_decode, process, Algo, Entry, Options};
use std::path::PathBuf;

const ALGOS: &[(&str, Option<Algo>)] = &[
    ("None (plain / compressed)", None),
    ("AES-128-CBC", Some(Algo::Aes128Cbc)),
    ("AES-192-CBC", Some(Algo::Aes192Cbc)),
    ("AES-256-CBC", Some(Algo::Aes256Cbc)),
    ("AES-128-ECB", Some(Algo::Aes128Ecb)),
    ("AES-192-ECB", Some(Algo::Aes192Ecb)),
    ("AES-256-ECB", Some(Algo::Aes256Ecb)),
    ("DES-CBC", Some(Algo::DesCbc)),
    ("DES-ECB", Some(Algo::DesEcb)),
];

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CREDIT: &str = "Developed by Muhammad Hamza Mushtaq (mhmdeve)";

#[derive(PartialEq, Clone, Copy)]
enum Category {
    All,
    Wifi,
    Admin,
    Internet,
    Voip,
    Other,
}

fn category_of(key: &str) -> Category {
    let k = key.to_ascii_lowercase();
    if [
        "essid",
        "ssid",
        "wpa",
        "wep",
        "keypassphrase",
        "preshared",
        "wlan",
        "wifi",
    ]
    .iter()
    .any(|w| k.contains(w))
    {
        Category::Wifi
    } else if ["pppoe", "pptp", "l2tp", "wan", "dsl", "vlan", "internet"]
        .iter()
        .any(|w| k.contains(w))
    {
        Category::Internet
    } else if ["sip", "voip", "stun", "ivr", "proxy"]
        .iter()
        .any(|w| k.contains(w))
    {
        Category::Voip
    } else if [
        "user",
        "pass",
        "admin",
        "login",
        "auth",
        "account",
        "credential",
    ]
    .iter()
    .any(|w| k.contains(w))
    {
        Category::Admin
    } else {
        Category::Other
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Credentials,
    Raw,
}

struct App {
    file_path: Option<PathBuf>,
    file_bytes: Vec<u8>,
    info_text: String,
    algo_idx: usize,
    key_hex: String,
    iv_hex: String,
    show_key: bool,
    offset: String,
    all_fields: bool,
    hide_values: bool,
    search: String,
    sort_ascending: bool,
    entries: Vec<Entry>,
    raw_text: String,
    steps: Vec<String>,
    status: String,
    error: Option<String>,
    tab: Tab,
    category: Category,
    show_about: bool,
}

impl Default for App {
    fn default() -> Self {
        Self {
            file_path: None,
            file_bytes: Vec::new(),
            info_text: String::new(),
            algo_idx: 0,
            key_hex: String::new(),
            iv_hex: String::new(),
            show_key: false,
            offset: "0".to_string(),
            all_fields: false,
            hide_values: false,
            search: String::new(),
            sort_ascending: true,
            entries: Vec::new(),
            raw_text: String::new(),
            steps: Vec::new(),
            status: "Open a router config backup file to begin.".to_string(),
            error: None,
            tab: Tab::Credentials,
            category: Category::All,
            show_about: false,
        }
    }
}

impl App {
    fn load_file(&mut self, path: PathBuf) {
        match std::fs::read(&path) {
            Ok(bytes) => {
                let info = routerpassview::detect(&bytes);
                let profile_line = routerpassview::detect_profile(&bytes)
                    .map(|p| format!("\nProfile: {} ({})", p.name, p.vendor))
                    .unwrap_or_default();
                self.info_text = format!(
                    "Size: {} bytes\nFormat: {}\nEntropy: {:.2} bits/byte\nPrintable: {:.1}%{}",
                    info.size,
                    info.format,
                    info.entropy,
                    info.printable_ratio * 100.0,
                    info.compressed_offset
                        .map(|o| format!("\nGzip stream at offset {}", o))
                        .unwrap_or_default()
                ) + &profile_line;
                self.file_bytes = bytes;
                self.file_path = Some(path);
                self.error = None;
                self.extract();
            }
            Err(e) => {
                self.error = Some(format!("Cannot read {}: {}", path.display(), e));
            }
        }
    }

    fn extract(&mut self) {
        if self.file_bytes.is_empty() {
            return;
        }
        let algo = ALGOS[self.algo_idx].1;
        let (key, iv) = if algo.is_some() {
            match (hex_decode(&self.key_hex), hex_decode(&self.iv_hex)) {
                (Ok(k), Ok(v)) => (k, v),
                (Err(e), _) | (_, Err(e)) => {
                    self.error = Some(format!("Key/IV: {}", e));
                    return;
                }
            }
        } else {
            (Vec::new(), Vec::new())
        };
        let offset: usize = match self.offset.trim().parse() {
            Ok(n) => n,
            Err(_) => {
                self.error = Some("Offset must be a number.".to_string());
                return;
            }
        };
        let opts = Options {
            algo,
            key,
            iv,
            offset,
        };
        match process(&self.file_bytes, &opts) {
            Ok(processed) => {
                self.steps = processed.steps;
                self.raw_text = bytes_to_text(&processed.data);
                self.entries = extract_entries(&processed.data, !self.all_fields);
                self.error = None;
                self.status = if self.entries.is_empty() {
                    "No fields found. If the backup is encrypted, choose the algorithm \
                     and enter your key/IV, or enable \"Show all fields\"."
                        .to_string()
                } else {
                    format!("{} field(s) extracted.", self.entries.len())
                };
            }
            Err(e) => {
                self.error = Some(e);
                self.entries.clear();
            }
        }
    }

    fn visible_entries(&self) -> Vec<&Entry> {
        let q = self.search.to_ascii_lowercase();
        let mut v: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| {
                (self.category == Category::All || category_of(&e.key) == self.category)
                    && (q.is_empty()
                        || e.key.to_ascii_lowercase().contains(&q)
                        || e.value.to_ascii_lowercase().contains(&q))
            })
            .collect();
        v.sort_by(|a, b| {
            let ord = a.key.to_ascii_lowercase().cmp(&b.key.to_ascii_lowercase());
            if self.sort_ascending {
                ord
            } else {
                ord.reverse()
            }
        });
        v
    }

    fn export(&mut self, kind: &str) {
        let Some(path) = rfd::FileDialog::new()
            .set_file_name(format!("routerpassview.{}", kind))
            .add_filter(kind, &[kind])
            .save_file()
        else {
            return;
        };
        let content = if kind == "csv" {
            let mut s = String::from("key,value\n");
            for e in self.visible_entries() {
                s.push_str(&format!(
                    "{},{}\n",
                    csv_escape(&e.key),
                    csv_escape(&e.value)
                ));
            }
            s
        } else {
            let mut s = String::from("[\n");
            let vis = self.visible_entries();
            for (i, e) in vis.iter().enumerate() {
                s.push_str(&format!(
                    "  {{\"key\": \"{}\", \"value\": \"{}\"}}{}\n",
                    json_escape(&e.key),
                    json_escape(&e.value),
                    if i + 1 < vis.len() { "," } else { "" }
                ));
            }
            s.push_str("]\n");
            s
        };
        match std::fs::write(&path, content) {
            Ok(()) => self.status = format!("Exported to {}", path.display()),
            Err(e) => self.error = Some(format!("Export failed: {}", e)),
        }
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

impl eframe::App for App {
    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        // Persist convenience settings only — never the key/IV.
        storage.set_string("algo_idx", self.algo_idx.to_string());
        storage.set_string("all_fields", self.all_fields.to_string());
        if let Some(p) = &self.file_path {
            storage.set_string("last_file", p.display().to_string());
        }
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Drag and drop
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(path) = dropped.into_iter().next() {
            self.load_file(path);
        }

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("RouterPassView");
                ui.label(format!("v{}", VERSION));
                ui.separator();
                if ui.button("Open config backup...").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Router config", &["bin", "cfg", "conf", "xml", "txt", "gz"])
                        .add_filter("All files", &["*"])
                        .pick_file()
                    {
                        self.load_file(path);
                    }
                }
                if let Some(p) = &self.file_path {
                    ui.strong(
                        p.file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default(),
                    );
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("About").clicked() {
                        self.show_about = true;
                    }
                });
            });
        });

        if self.show_about {
            egui::Window::new("About RouterPassView")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .show(ctx, |ui| {
                    ui.heading(format!("RouterPassView v{}", VERSION));
                    ui.label("Recover usernames, passwords, SSIDs and keys from your own router's configuration backup. Fully offline; decryption uses a key you supply.");
                    ui.separator();
                    ui.strong(CREDIT);
                    ui.hyperlink_to(
                        "github.com/mhmdeve/routerpassview-rust",
                        "https://github.com/mhmdeve/routerpassview-rust",
                    );
                    ui.label("Licensed under the Apache License 2.0.");
                    ui.label("Copyright 2026 Muhammad Hamza Mushtaq");
                    if ui.button("Close").clicked() {
                        self.show_about = false;
                    }
                });
        }

        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(err) = &self.error {
                    ui.colored_label(egui::Color32::from_rgb(255, 110, 110), err);
                } else {
                    ui.label(&self.status);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.small(format!("{} - Apache-2.0", CREDIT));
                });
            });
        });

        egui::SidePanel::left("controls")
            .resizable(true)
            .default_width(300.0)
            .show(ctx, |ui| {
                ui.heading("File");
                if self.info_text.is_empty() {
                    ui.label("No file loaded.\n\nOpen a backup or drag it into this window. Only use backups of routers you own.");
                } else {
                    ui.monospace(&self.info_text);
                }
                ui.separator();

                ui.heading("Decryption (optional)");
                ui.label("Algorithm");
                egui::ComboBox::from_id_salt("algo")
                    .selected_text(ALGOS[self.algo_idx].0)
                    .show_ui(ui, |ui| {
                        for (i, (name, _)) in ALGOS.iter().enumerate() {
                            ui.selectable_value(&mut self.algo_idx, i, *name);
                        }
                    });
                if let Some(algo) = ALGOS[self.algo_idx].1 {
                    ui.label(format!("Key ({} hex chars)", algo.key_len() * 2));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.key_hex)
                            .password(!self.show_key)
                            .hint_text("hex key"),
                    );
                    if algo.iv_len() > 0 {
                        ui.label(format!("IV ({} hex chars)", algo.iv_len() * 2));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.iv_hex)
                                .password(!self.show_key)
                                .hint_text("hex IV"),
                        );
                    }
                    ui.checkbox(&mut self.show_key, "Show key/IV");
                    ui.small("Key is kept in memory only, never saved.");
                }
                ui.horizontal(|ui| {
                    ui.label("Header offset:");
                    ui.add(egui::TextEdit::singleline(&mut self.offset).desired_width(70.0));
                });
                ui.checkbox(&mut self.all_fields, "Show all fields");
                if ui.button("Extract").clicked() {
                    self.extract();
                }
                if !self.steps.is_empty() {
                    ui.separator();
                    ui.heading("Processing");
                    for s in &self.steps {
                        ui.small(s);
                    }
                }
            });

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Credentials, "Credentials");
                ui.selectable_value(&mut self.tab, Tab::Raw, "Raw payload");
                ui.separator();
                ui.label("Search:");
                ui.add(egui::TextEdit::singleline(&mut self.search).desired_width(180.0));
                ui.checkbox(&mut self.hide_values, "Hide values");
                if ui.button("Copy all").clicked() {
                    let text = self
                        .visible_entries()
                        .iter()
                        .map(|e| format!("{} = {}", e.key, e.value))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ctx.copy_text(text);
                    self.status = "All visible fields copied.".to_string();
                }
                if ui.button("Export CSV").clicked() {
                    self.export("csv");
                }
                if ui.button("Export JSON").clicked() {
                    self.export("json");
                }
            });
            ui.horizontal_wrapped(|ui| {
                for (cat, label) in [
                    (Category::All, "All"),
                    (Category::Wifi, "Wi-Fi"),
                    (Category::Admin, "Admin / Accounts"),
                    (Category::Internet, "Internet / PPPoE"),
                    (Category::Voip, "VoIP / SIP"),
                    (Category::Other, "Other"),
                ] {
                    ui.selectable_value(&mut self.category, cat, label);
                }
                if !self.entries.is_empty() {
                    ui.separator();
                    ui.small(format!(
                        "Showing {} of {} fields",
                        self.visible_entries().len(),
                        self.entries.len()
                    ));
                }
            });
            ui.separator();

            match self.tab {
                Tab::Raw => {
                    egui::ScrollArea::both().show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut self.raw_text.as_str())
                                .font(egui::TextStyle::Monospace)
                                .desired_width(f32::INFINITY),
                        );
                    });
                }
                Tab::Credentials => {
                    if self.entries.is_empty() {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            ui.heading("Open your router config backup");
                            ui.label(
                                "Click \"Open config backup...\" or drag the file here.\n\
                                 Usernames, passwords, SSIDs and keys will appear here, grouped and searchable.",
                            );
                            ui.add_space(10.0);
                            ui.small("Only use backups of routers you own. Everything runs offline.");
                        });
                        return;
                    }
                    let mut copy: Option<String> = None;
                    egui::ScrollArea::both().show(ui, |ui| {
                        egui::Grid::new("entries")
                            .striped(true)
                            .num_columns(3)
                            .min_col_width(180.0)
                            .show(ui, |ui| {
                                if ui
                                    .button(if self.sort_ascending {
                                        "Field (A-Z)"
                                    } else {
                                        "Field (Z-A)"
                                    })
                                    .clicked()
                                {
                                    self.sort_ascending = !self.sort_ascending;
                                }
                                ui.strong("Value");
                                ui.strong("");
                                ui.end_row();
                                for e in self.visible_entries() {
                                    ui.label(&e.key);
                                    if self.hide_values {
                                        ui.monospace("********");
                                    } else {
                                        ui.monospace(&e.value);
                                    }
                                    if ui.small_button("Copy").clicked() {
                                        copy = Some(e.value.clone());
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                    if let Some(v) = copy {
                        ctx.copy_text(v);
                        self.status = "Value copied to clipboard.".to_string();
                    }
                }
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 700.0])
            .with_min_inner_size([760.0, 480.0])
            .with_title(format!("RouterPassView v{}", VERSION))
            .with_icon(egui::IconData {
                rgba: routerpassview::profiles::base64_decode(include_bytes!(
                    "../../assets/icon-64.rgba.b64"
                ))
                .unwrap_or_default(),
                width: 64,
                height: 64,
            }),
        ..Default::default()
    };
    eframe::run_native(
        "RouterPassView",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            let mut style = (*cc.egui_ctx.style()).clone();
            for (text_style, size) in [
                (egui::TextStyle::Body, 16.0),
                (egui::TextStyle::Button, 16.0),
                (egui::TextStyle::Monospace, 15.0),
                (egui::TextStyle::Heading, 22.0),
            ] {
                if let Some(font) = style.text_styles.get_mut(&text_style) {
                    font.size = size;
                }
            }
            style.spacing.item_spacing = egui::vec2(8.0, 8.0);
            style.spacing.button_padding = egui::vec2(10.0, 6.0);
            cc.egui_ctx.set_style(style);

            let mut app = App::default();
            if let Some(storage) = cc.storage {
                if let Some(v) = storage.get_string("algo_idx") {
                    if let Ok(i) = v.parse::<usize>() {
                        if i < ALGOS.len() {
                            app.algo_idx = i;
                        }
                    }
                }
                if let Some(v) = storage.get_string("all_fields") {
                    app.all_fields = v == "true";
                }
                if let Some(v) = storage.get_string("last_file") {
                    let p = PathBuf::from(v);
                    if p.exists() {
                        app.load_file(p);
                    }
                }
            }
            // Optional: open a file passed on the command line.
            if let Some(arg) = std::env::args().nth(1) {
                let p = PathBuf::from(arg);
                if p.exists() {
                    app.load_file(p);
                }
            }
            Ok(Box::new(app))
        }),
    )
}

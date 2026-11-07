#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod engine;

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};
use engine::{Finding, Progress, QItem, Sev};

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Scan,
    Quarantine,
}

struct App {
    tab: Tab,
    path: String,
    prog: Arc<Progress>,
    out: Arc<Mutex<Vec<Finding>>>,
    results: Vec<Finding>,
    started: Option<Instant>,
    elapsed: Duration,
    running: bool,
    selected: Option<usize>,
    msg: String,
    quar: Vec<QItem>,
    qsel: Option<usize>,
    db_size: usize,
}

fn fmt_size(b: u64) -> String {
    let g = 1024.0 * 1024.0 * 1024.0;
    let m = 1024.0 * 1024.0;
    if b as f64 >= g { format!("{:.2} GB", b as f64 / g) } else { format!("{:.0} MB", b as f64 / m) }
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        Self {
            tab: Tab::Scan,
            path: String::new(),
            prog: Arc::new(Progress::default()),
            out: Arc::new(Mutex::new(Vec::new())),
            results: Vec::new(),
            started: None,
            elapsed: Duration::ZERO,
            running: false,
            selected: None,
            msg: String::new(),
            quar: engine::q_list(),
            qsel: None,
            db_size: engine::load_db().len(),
        }
    }

    fn start(&mut self, roots: Vec<PathBuf>) {
        if self.running || roots.is_empty() {
            return;
        }
        let db = Arc::new(engine::load_db());
        self.db_size = db.len();
        self.prog = Arc::new(Progress::default());
        self.out = Arc::new(Mutex::new(Vec::new()));
        self.results.clear();
        self.selected = None;
        self.msg.clear();
        self.running = true;
        self.started = Some(Instant::now());
        let (p, o) = (self.prog.clone(), self.out.clone());
        std::thread::spawn(move || engine::scan(roots, db, p, o));
    }

    fn poll(&mut self) {
        if self.running {
            let mut r = self.out.lock().unwrap().clone();
            r.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.path.cmp(&b.path)));
            self.results = r;
            if let Some(s) = self.started {
                self.elapsed = s.elapsed();
            }
            if self.prog.done.load(Ordering::Relaxed) {
                self.running = false;
            }
        }
    }

    fn quarantine_where(&mut self, pred: impl Fn(&Finding) -> bool) {
        let mut done = 0;
        let mut err = String::new();
        let mut keep = Vec::new();
        for f in std::mem::take(&mut self.results) {
            if pred(&f) {
                match engine::quarantine(&f) {
                    Ok(()) => done += 1,
                    Err(e) => {
                        err = e;
                        keep.push(f);
                    }
                }
            } else {
                keep.push(f);
            }
        }
        self.results = keep;
        self.selected = None;
        self.quar = engine::q_list();
        self.msg = if err.is_empty() { format!("Moved {done} file(s) to quarantine") } else { format!("Moved {done}. Error: {err}") };
    }

    fn scan_ui(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!self.running, |ui| {
                if ui.button(RichText::new("Quick scan").strong()).clicked() {
                    self.start(engine::quick_roots());
                }
                ui.separator();
                for d in engine::drives() {
                    if ui.button(format!("Full scan {}", d.display())).clicked() {
                        self.start(vec![d]);
                    }
                }
                ui.separator();
                ui.add(egui::TextEdit::singleline(&mut self.path).hint_text("Folder path...").desired_width(220.0));
                if ui.button("Scan folder").clicked() {
                    self.start(vec![PathBuf::from(self.path.trim())]);
                }
            });
            if self.running && ui.button("Cancel").clicked() {
                self.prog.cancel.store(true, Ordering::Relaxed);
            }
        });
        ui.add_space(6.0);

        let files = self.prog.files.load(Ordering::Relaxed);
        let hashed = self.prog.hashed.load(Ordering::Relaxed);
        let bytes = self.prog.bytes.load(Ordering::Relaxed);
        let secs = self.elapsed.as_secs_f32().max(0.001);
        let status = if self.running { "Scanning..." } else if self.started.is_some() { if self.prog.cancel.load(Ordering::Relaxed) { "Cancelled" } else { "Finished" } } else { "Ready" };
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(status).strong());
            ui.label(format!("{files} files ({:.0}/s)", files as f32 / secs));
            ui.label(format!("{hashed} programs checked, {}", fmt_size(bytes)));
            ui.label(format!("{:.0}s", secs));
            ui.label(RichText::new(format!("signatures: {}", self.db_size)).weak());
        });
        if self.running {
            ui.add(egui::ProgressBar::new(0.0).animate(true).desired_width(f32::INFINITY));
        }
        let threats = self.results.iter().filter(|r| r.sev == Sev::Malware).count();
        let sus = self.results.iter().filter(|r| r.sev == Sev::High).count();
        let low = self.results.iter().filter(|r| r.sev == Sev::Low).count();
        ui.horizontal(|ui| {
            let c = if threats > 0 { Color32::LIGHT_RED } else { Color32::LIGHT_GREEN };
            ui.label(RichText::new(format!("Malware: {threats}")).color(c).strong());
            ui.label(RichText::new(format!("Suspicious: {sus}")).color(Color32::YELLOW));
            ui.label(RichText::new(format!("Check: {low}")).weak());
        });
        ui.horizontal(|ui| {
            let can = self.selected.and_then(|i| self.results.get(i)).is_some();
            if ui.add_enabled(can, egui::Button::new("Quarantine selected")).clicked() {
                if let Some(sel) = self.selected.and_then(|i| self.results.get(i)).cloned() {
                    self.quarantine_where(|f| f.path == sel.path);
                }
            }
            if ui.add_enabled(threats + sus > 0, egui::Button::new("Quarantine all Malware + Suspicious")).clicked() {
                self.quarantine_where(|f| f.sev >= Sev::High);
            }
            if !self.msg.is_empty() {
                ui.label(RichText::new(&self.msg).weak());
            }
        });
        ui.add_space(4.0);

        let rows = &self.results;
        let selected = self.selected;
        let mut clicked = None;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .column(Column::exact(90.0))
            .column(Column::initial(380.0).clip(true))
            .column(Column::remainder().clip(true))
            .header(22.0, |mut h| {
                h.col(|ui| { ui.strong("Result"); });
                h.col(|ui| { ui.strong("File"); });
                h.col(|ui| { ui.strong("Reason"); });
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let i = row.index();
                    let r = &rows[i];
                    row.set_selected(selected == Some(i));
                    row.col(|ui| {
                        let c = match r.sev { Sev::Malware => Color32::LIGHT_RED, Sev::High => Color32::YELLOW, Sev::Low => Color32::GRAY };
                        ui.label(RichText::new(r.sev.label()).color(c).strong());
                    });
                    row.col(|ui| { ui.label(r.path.display().to_string()); });
                    row.col(|ui| { ui.label(&r.reason); });
                    if row.response().clicked() {
                        clicked = Some(i);
                    }
                });
            });
        if clicked.is_some() {
            self.selected = clicked;
        }
    }

    fn quarantine_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Quarantined files are renamed to .quar and cannot run. Restore puts the file back where it was.").weak());
        ui.horizontal(|ui| {
            let can = self.qsel.and_then(|i| self.quar.get(i)).is_some();
            if ui.add_enabled(can, egui::Button::new("Restore")).clicked() {
                if let Some(it) = self.qsel.and_then(|i| self.quar.get(i)).cloned() {
                    self.msg = match engine::restore(&it.id) { Ok(()) => "Restored".into(), Err(e) => e };
                    self.quar = engine::q_list();
                    self.qsel = None;
                }
            }
            if ui.add_enabled(can, egui::Button::new("Delete permanently")).clicked() {
                if let Some(it) = self.qsel.and_then(|i| self.quar.get(i)).cloned() {
                    self.msg = match engine::delete_forever(&it.id) { Ok(()) => "Deleted".into(), Err(e) => e };
                    self.quar = engine::q_list();
                    self.qsel = None;
                }
            }
            if ui.button("Refresh").clicked() {
                self.quar = engine::q_list();
            }
            if !self.msg.is_empty() {
                ui.label(RichText::new(&self.msg).weak());
            }
        });
        ui.add_space(4.0);
        let rows = &self.quar;
        let sel = self.qsel;
        let mut clicked = None;
        TableBuilder::new(ui)
            .striped(true)
            .sense(egui::Sense::click())
            .column(Column::initial(420.0).clip(true))
            .column(Column::remainder().clip(true))
            .header(22.0, |mut h| {
                h.col(|ui| { ui.strong("Original path"); });
                h.col(|ui| { ui.strong("Reason"); });
            })
            .body(|body| {
                body.rows(20.0, rows.len(), |mut row| {
                    let i = row.index();
                    row.set_selected(sel == Some(i));
                    row.col(|ui| { ui.label(rows[i].original.display().to_string()); });
                    row.col(|ui| { ui.label(&rows[i].reason); });
                    if row.response().clicked() {
                        clicked = Some(i);
                    }
                });
            });
        if clicked.is_some() {
            self.qsel = clicked;
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _f: &mut eframe::Frame) {
        self.poll();
        ui.ctx().request_repaint_after(if self.running { Duration::from_millis(150) } else { Duration::from_secs(1) });
        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Scan, "Scan");
                if ui.selectable_value(&mut self.tab, Tab::Quarantine, format!("Quarantine ({})", self.quar.len())).clicked() {
                    self.quar = engine::q_list();
                }
            });
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Scan => self.scan_ui(ui),
            Tab::Quarantine => self.quarantine_ui(ui),
        });
    }
}

/// `rustscan --scan <folder>` : console mode (also used for testing).
fn cli(path: &str) {
    let db = Arc::new(engine::load_db());
    let prog = Arc::new(Progress::default());
    let out = Arc::new(Mutex::new(Vec::new()));
    let t = Instant::now();
    engine::scan(vec![PathBuf::from(path)], db.clone(), prog.clone(), out.clone());
    let mut r = out.lock().unwrap().clone();
    r.sort_by(|a, b| b.sev.cmp(&a.sev));
    for f in &r {
        println!("[{}] {} :: {}", f.sev.label(), f.path.display(), f.reason);
    }
    println!(
        "{} files, {} programs hashed ({} MB), {} findings, {:.2}s, {} signatures",
        prog.files.load(Ordering::Relaxed),
        prog.hashed.load(Ordering::Relaxed),
        prog.bytes.load(Ordering::Relaxed) / 1048576,
        r.len(),
        t.elapsed().as_secs_f32(),
        db.len()
    );
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--scan" {
        cli(&args[2]);
        return Ok(());
    }
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_title("RustScan").with_inner_size([900.0, 560.0]).with_min_inner_size([640.0, 400.0]),
        multisampling: 0,
        depth_buffer: 0,
        stencil_buffer: 0,
        ..Default::default()
    };
    eframe::run_native("RustScan", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

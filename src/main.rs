#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod engine;
mod protect;

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, Pos2, RichText, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use engine::{Finding, Progress, QItem, Sev};
use protect::{Event, Settings, Shared};

// ---- palette (Radar / neon) ----
const BG: Color32 = Color32::from_rgb(13, 8, 32);
const PANEL: Color32 = Color32::from_rgb(20, 13, 44);
const LINE: Color32 = Color32::from_rgb(47, 37, 97);
const TEXT: Color32 = Color32::from_rgb(234, 230, 255);
const MUTED: Color32 = Color32::from_rgb(167, 155, 214);
const CYAN: Color32 = Color32::from_rgb(34, 229, 255);
const PINK: Color32 = Color32::from_rgb(255, 59, 141);
const AMBER: Color32 = Color32::from_rgb(255, 200, 61);

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Scan,
    Protection,
    Quarantine,
}

#[derive(Clone, Copy)]
enum TrayMsg {
    Open,
    Toggle,
    Quit,
}

#[cfg(windows)]
mod tray {
    use super::TrayMsg;
    use std::sync::mpsc;
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

    fn icon() -> Icon {
        // radar-like 32x32 icon generated in code: cyan ring, dark disc, cyan dot
        let n = 32i32;
        let mut px = Vec::with_capacity((n * n * 4) as usize);
        for y in 0..n {
            for x in 0..n {
                let (dx, dy) = ((x - 16) as f32 + 0.5, (y - 16) as f32 + 0.5);
                let d = (dx * dx + dy * dy).sqrt();
                let c: [u8; 4] = if d <= 3.5 {
                    [34, 229, 255, 255]
                } else if d <= 9.0 {
                    [20, 13, 44, 255]
                } else if d <= 14.5 {
                    [34, 229, 255, 255]
                } else {
                    [0, 0, 0, 0]
                };
                px.extend_from_slice(&c);
            }
        }
        Icon::from_rgba(px, n as u32, n as u32).expect("icon")
    }

    pub fn create(ctx: &eframe::egui::Context) -> Option<(TrayIcon, mpsc::Receiver<TrayMsg>)> {
        let (tx, rx) = mpsc::channel::<TrayMsg>();
        let menu = Menu::new();
        let open = MenuItem::with_id("open", "Open ThunderScan", true, None);
        let toggle = MenuItem::with_id("toggle", "Pause / resume protection", true, None);
        let quit = MenuItem::with_id("quit", "Exit", true, None);
        menu.append(&open).ok()?;
        menu.append(&toggle).ok()?;
        menu.append(&quit).ok()?;

        let (tx1, c1) = (std::sync::Mutex::new(tx.clone()), ctx.clone());
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            let m = if e.id == "open" {
                TrayMsg::Open
            } else if e.id == "toggle" {
                TrayMsg::Toggle
            } else {
                TrayMsg::Quit
            };
            let _ = tx1.lock().unwrap().send(m);
            c1.request_repaint();
        }));
        let (tx2, c2) = (std::sync::Mutex::new(tx), ctx.clone());
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                let _ = tx2.lock().unwrap().send(TrayMsg::Open);
                c2.request_repaint();
            }
        }));
        let t = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("ThunderScan: protection active")
            .with_icon(icon())
            .build()
            .ok()?;
        Some((t, rx))
    }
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
    // protection / tray
    settings: Settings,
    shared: Arc<Shared>,
    log: Vec<String>,
    sys: sysinfo::System,
    own_mb: u64,
    last_gov: Instant,
    last_trim: Instant,
    was_downloading: bool,
    hidden: bool,
    quitting: bool,
    tray_rx: Option<std::sync::mpsc::Receiver<TrayMsg>>,
    _tray: Option<Box<dyn std::any::Any>>,
}

fn sev_color(s: Sev) -> Color32 {
    match s {
        Sev::Malware => PINK,
        Sev::High => AMBER,
        Sev::Low => MUTED,
    }
}

fn fmt_size(b: u64) -> String {
    let g = 1024.0 * 1024.0 * 1024.0;
    let m = 1024.0 * 1024.0;
    if b as f64 >= g { format!("{:.2} GB", b as f64 / g) } else { format!("{:.0} MB", b as f64 / m) }
}

fn setup_style(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.extreme_bg_color = Color32::from_rgb(9, 5, 24);
    v.faint_bg_color = Color32::from_rgb(18, 12, 40);
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = Color32::from_rgba_unmultiplied(34, 229, 255, 50);
    v.selection.stroke = Stroke::new(1.0, CYAN);
    v.hyperlink_color = CYAN;
    let r = egui::CornerRadius::same(10);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, LINE);
    v.widgets.inactive.bg_fill = Color32::from_rgb(34, 24, 74);
    v.widgets.inactive.weak_bg_fill = Color32::from_rgb(34, 24, 74);
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(74, 61, 138));
    v.widgets.hovered.bg_fill = Color32::from_rgb(52, 38, 110);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(52, 38, 110);
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, CYAN);
    v.widgets.active.bg_fill = Color32::from_rgb(70, 52, 140);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(70, 52, 140);
    v.widgets.inactive.corner_radius = r;
    v.widgets.hovered.corner_radius = r;
    v.widgets.active.corner_radius = r;
    ctx.set_visuals(v);
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(10.0, 8.0);
        s.spacing.button_padding = Vec2::new(16.0, 8.0);
    });
}

fn primary(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).strong().color(Color32::from_rgb(6, 4, 26))).fill(CYAN).corner_radius(10)
}

fn danger(text: &str) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text.to_string()).strong().color(Color32::WHITE)).fill(PINK).corner_radius(10)
}

/// Radar: rings, rotating sweep while scanning, and one blip per finding.
fn radar(ui: &mut egui::Ui, running: bool, results: &[Finding]) {
    let size = 250.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    let p = ui.painter_at(rect);
    let c = rect.center();
    let r = size / 2.0 - 4.0;
    // soft glow (concentric translucent discs instead of a radial gradient)
    for i in 0..6 {
        let k = i as f32 / 6.0;
        p.circle_filled(c, r * (1.0 - k * 0.12), Color32::from_rgba_unmultiplied(34, 229, 255, 6));
    }
    let ring = Stroke::new(1.2, Color32::from_rgb(60, 47, 122));
    for f in [1.0, 0.7, 0.39] {
        p.circle_stroke(c, r * f, ring);
    }
    p.line_segment([Pos2::new(c.x - r, c.y), Pos2::new(c.x + r, c.y)], ring);
    p.line_segment([Pos2::new(c.x, c.y - r), Pos2::new(c.x, c.y + r)], ring);

    // sweep
    let t = ui.input(|i| i.time) as f32;
    let ang = if running { t * 2.2 } else { -std::f32::consts::FRAC_PI_2 };
    let pos = |a: f32, rr: f32| Pos2::new(c.x + rr * a.cos(), c.y + rr * a.sin());
    let mut mesh = egui::epaint::Mesh::default();
    let steps = 24;
    let span = 1.1f32;
    let mut prev = None;
    for s in 0..=steps {
        let a = ang - span * (s as f32 / steps as f32);
        let alpha = (70.0 * (1.0 - s as f32 / steps as f32)) as u8;
        let idx = mesh.vertices.len() as u32;
        mesh.colored_vertex(pos(a, r), Color32::from_rgba_unmultiplied(34, 229, 255, alpha / 4));
        if let Some(pi) = prev {
            let ci = mesh.vertices.len() as u32;
            mesh.colored_vertex(c, Color32::from_rgba_unmultiplied(34, 229, 255, alpha));
            mesh.add_triangle(ci, pi, idx);
        }
        prev = Some(idx);
    }
    p.add(egui::Shape::mesh(mesh));
    p.line_segment([c, pos(ang, r)], Stroke::new(2.0, CYAN));
    p.circle_filled(c, 4.0, CYAN);

    // blips: stable pseudo-random position per file
    for f in results {
        let mut h = DefaultHasher::new();
        f.path.hash(&mut h);
        let x = h.finish();
        let a = (x % 6283) as f32 / 1000.0;
        let rr = r * (0.25 + ((x >> 16) % 700) as f32 / 1000.0);
        let col = sev_color(f.sev);
        let q = pos(a, rr);
        p.circle_filled(q, 5.0, col);
        if f.sev == Sev::Malware {
            p.circle_stroke(q, 11.0, Stroke::new(1.0, col.gamma_multiply(0.5)));
        }
    }
}

fn tile(ui: &mut egui::Ui, n: usize, label: &str, col: Color32) {
    egui::Frame::new()
        .fill(col.gamma_multiply(0.10))
        .stroke(Stroke::new(1.0, if n > 0 { col } else { col.gamma_multiply(0.45) }))
        .corner_radius(12)
        .inner_margin(egui::Margin::symmetric(14, 8))
        .show(ui, |ui| {
            ui.set_width(96.0);
            ui.label(RichText::new(n.to_string()).size(26.0).strong().color(col));
            ui.label(RichText::new(label).small().color(col.gamma_multiply(0.85)));
        });
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_style(&cc.egui_ctx);
        let mut app = Self::blank(&cc.egui_ctx);
        // testing aid: THUNDERSCAN_AUTOSCAN=<folder> starts a scan on launch
        if let Ok(p) = std::env::var("THUNDERSCAN_AUTOSCAN") {
            app.start(vec![PathBuf::from(p)]);
        }
        app
    }

    fn apply_protection(&mut self) {
        let defs = protect::default_folders();
        let folders: Vec<PathBuf> = defs.iter().enumerate().filter(|(i, _)| self.settings.folders.get(*i).copied().unwrap_or(false)).map(|(_, (_, p))| p.clone()).collect();
        *self.shared.folders.lock().unwrap() = folders;
        self.shared.enabled.store(self.settings.protect, Ordering::Relaxed);
        self.shared.auto_quarantine.store(self.settings.auto_quarantine, Ordering::Relaxed);
        self.shared.watch_gen.fetch_add(1, Ordering::Relaxed);
        self.settings.save();
    }

    fn blank(ctx: &egui::Context) -> Self {
        let settings = Settings::load();
        let shared = Shared::new();
        let c = ctx.clone();
        protect::start(shared.clone(), move || c.request_repaint());
        // heartbeat: keeps the governor and event queue running while the window is hidden
        let c2 = ctx.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(1500));
            c2.request_repaint();
        });
        #[allow(unused_mut)]
        let mut tray_rx = None;
        #[allow(unused_mut)]
        let mut keep: Option<Box<dyn std::any::Any>> = None;
        #[cfg(windows)]
        if let Some((t, rx)) = tray::create(ctx) {
            tray_rx = Some(rx);
            keep = Some(Box::new(t));
        }
        let mut app = Self {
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
            settings,
            shared,
            log: Vec::new(),
            sys: sysinfo::System::new().expect("system info"),
            own_mb: 0,
            last_gov: Instant::now(),
            last_trim: Instant::now(),
            was_downloading: false,
            hidden: std::env::args().any(|a| a == "--tray") && keep.is_some(),
            quitting: false,
            tray_rx,
            _tray: keep,
        };
        app.apply_protection();
        app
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

    /// Runs before every UI pass and also while the window is hidden in the tray.
    fn background(&mut self, ctx: &egui::Context) {
        self.poll();

        // tray menu / clicks
        let msgs: Vec<TrayMsg> = self.tray_rx.as_ref().map(|r| r.try_iter().collect()).unwrap_or_default();
        for m in msgs {
            match m {
                TrayMsg::Open => self.show_window(ctx),
                TrayMsg::Toggle => {
                    self.settings.protect = !self.settings.protect;
                    self.apply_protection();
                }
                TrayMsg::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
        // close button -> hide to tray (only when a tray icon exists)
        if self.tray_rx.is_some() && !self.quitting && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.hidden = true;
            protect::trim_memory();
        }

        // protection events
        let evs: Vec<Event> = std::mem::take(&mut *self.shared.events.lock().unwrap());
        let mut alert = false;
        for e in evs {
            match e {
                Event::Info(t) => self.log.push(t),
                Event::Found(f) => {
                    self.log.push(format!("{}: {} ({})", f.sev.label().to_uppercase(), f.path.display(), f.reason));
                    if f.sev >= Sev::High {
                        alert = true;
                    }
                    if !self.running && !self.results.iter().any(|r| r.path == f.path) {
                        self.results.push(f);
                        self.results.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.path.cmp(&b.path)));
                    }
                }
                Event::Quarantined(p) => {
                    self.log.push(format!("Quarantined: {}", p.display()));
                    self.results.retain(|r| r.path != p);
                    self.quar = engine::q_list();
                }
            }
        }
        if self.log.len() > 100 {
            let n = self.log.len() - 100;
            self.log.drain(..n);
        }
        if alert && self.hidden {
            self.show_window(ctx);
        }

        // memory governor: no limit while a download is being handled, IDLE_LIMIT_MB otherwise
        let downloading = self.shared.downloading.load(Ordering::Relaxed);
        if self.last_gov.elapsed() >= Duration::from_secs(3) {
            self.last_gov = Instant::now();
            self.own_mb = protect::own_mem_mb(&mut self.sys);
            if !downloading {
                let over = self.own_mb > protect::IDLE_LIMIT_MB;
                let just_finished = self.was_downloading;
                if over && !self.running && self.hidden {
                    self.results.retain(|r| r.sev >= Sev::High); // drop low-value results
                }
                if over || just_finished || (self.hidden && self.last_trim.elapsed() > Duration::from_secs(10)) {
                    protect::trim_memory();
                    self.last_trim = Instant::now();
                }
            }
        }
        self.was_downloading = downloading;
    }

    fn show_window(&mut self, ctx: &egui::Context) {
        self.hidden = false;
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn protection_ui(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let downloading = self.shared.downloading.load(Ordering::Relaxed);
        egui::Frame::new().fill(PANEL).stroke(Stroke::new(1.0, LINE)).corner_radius(14).inner_margin(egui::Margin::same(14)).show(ui, |ui| {
            ui.horizontal(|ui| {
                changed |= ui.checkbox(&mut self.settings.protect, RichText::new("Real-time protection").strong()).changed();
                let (txt, col) = if !self.settings.protect {
                    ("OFF".to_string(), PINK)
                } else if downloading {
                    ("Download in progress: no memory limit".to_string(), AMBER)
                } else {
                    (format!("Idle: memory kept under {} MB", protect::IDLE_LIMIT_MB), CYAN)
                };
                ui.label(RichText::new(txt).color(col));
            });
            ui.label(RichText::new(format!("This app is using {} MB", self.own_mb)).color(MUTED));
            ui.add_space(6.0);
            ui.label(RichText::new("WATCHED FOLDERS").small().color(MUTED).strong());
            for (i, (name, path)) in protect::default_folders().iter().enumerate() {
                if let Some(b) = self.settings.folders.get_mut(i) {
                    changed |= ui.checkbox(b, format!("{name}  ({})", path.display())).changed();
                }
            }
            ui.add_space(6.0);
            changed |= ui.checkbox(&mut self.settings.auto_quarantine, "Quarantine known malware automatically (suspicious files only raise an alert)").changed();
            let prev = self.settings.autostart;
            if ui.checkbox(&mut self.settings.autostart, "Start with Windows (in the tray)").changed() && prev != self.settings.autostart {
                protect::set_autostart(self.settings.autostart);
                changed = true;
            }
        });
        if changed {
            self.apply_protection();
        }
        ui.add_space(8.0);
        ui.label(RichText::new("EVENTS").small().color(MUTED).strong());
        egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
            for l in &self.log {
                ui.label(RichText::new(l).color(TEXT).small());
            }
            if self.log.is_empty() {
                ui.label(RichText::new("Nothing yet.").color(MUTED));
            }
        });
    }

    fn quarantine_where(&mut self, pred: impl Fn(&Finding) -> bool) {
        let (mut done, mut err, mut keep) = (0, String::new(), Vec::new());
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
        let files = self.prog.files.load(Ordering::Relaxed);
        let hashed = self.prog.hashed.load(Ordering::Relaxed);
        let bytes = self.prog.bytes.load(Ordering::Relaxed);
        let secs = self.elapsed.as_secs_f32();
        let n_m = self.results.iter().filter(|r| r.sev == Sev::Malware).count();
        let n_s = self.results.iter().filter(|r| r.sev == Sev::High).count();
        let n_c = self.results.iter().filter(|r| r.sev == Sev::Low).count();
        let total = n_m + n_s + n_c;
        let cancelled = self.prog.cancel.load(Ordering::Relaxed);
        let (status, headline) = if self.running {
            (format!("SCANNING · {secs:.0} S"), format!("{files} files checked"))
        } else if self.started.is_none() {
            ("READY".to_string(), "Ready to scan".to_string())
        } else {
            let st = if cancelled { "SCAN CANCELLED" } else { "SCAN COMPLETE" };
            (format!("{st} · {secs:.1} S"), if total == 0 { "No threats found".to_string() } else { format!("{total} target{} detected", if total == 1 { "" } else { "s" }) })
        };

        ui.horizontal_top(|ui| {
            radar(ui, self.running, &self.results);
            ui.add_space(14.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(status).color(CYAN).small().strong());
                let hc = if !self.running && n_m > 0 { PINK } else { TEXT };
                ui.label(RichText::new(headline).size(30.0).strong().color(hc));
                ui.label(RichText::new(format!("{files} files ({:.0}/s) · {hashed} programs · {} · signatures {}", files as f32 / secs.max(0.001), fmt_size(bytes), self.db_size)).color(MUTED).small());
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    tile(ui, n_m, "MALWARE", PINK);
                    tile(ui, n_s, "SUSPICIOUS", AMBER);
                    tile(ui, n_c, "CHECK", MUTED);
                });
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled_ui(!self.running, |ui| {
                        if ui.add(primary("Quick scan")).clicked() {
                            self.start(engine::quick_roots());
                        }
                        for d in engine::drives() {
                            if ui.button(format!("Full scan {}", d.display())).clicked() {
                                self.start(vec![d]);
                            }
                        }
                    });
                    if self.running && ui.button("Cancel").clicked() {
                        self.prog.cancel.store(true, Ordering::Relaxed);
                    }
                });
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(!self.running, |ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.path).hint_text("Folder path...").desired_width(200.0));
                        if ui.button("Scan folder").clicked() {
                            self.start(vec![PathBuf::from(self.path.trim())]);
                        }
                    });
                });
            });
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let can = self.selected.and_then(|i| self.results.get(i)).is_some();
            if ui.add_enabled(can, egui::Button::new("Quarantine selected")).clicked() {
                if let Some(sel) = self.selected.and_then(|i| self.results.get(i)).cloned() {
                    self.quarantine_where(|f| f.path == sel.path);
                }
            }
            if ui.add_enabled(n_m + n_s > 0, danger("Quarantine all")).clicked() {
                self.quarantine_where(|f| f.sev >= Sev::High);
            }
            if !self.msg.is_empty() {
                ui.label(RichText::new(&self.msg).color(MUTED));
            }
        });
        ui.add_space(2.0);

        let rows = &self.results;
        let selected = self.selected;
        let mut clicked = None;
        egui::Frame::new().fill(PANEL).stroke(Stroke::new(1.0, LINE)).corner_radius(14).inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
            TableBuilder::new(ui)
                .striped(false)
                .resizable(true)
                .sense(egui::Sense::click())
                .column(Column::exact(110.0))
                .column(Column::initial(360.0).clip(true))
                .column(Column::remainder().clip(true))
                .header(24.0, |mut h| {
                    h.col(|ui| { ui.label(RichText::new("RESULT").small().color(MUTED).strong()); });
                    h.col(|ui| { ui.label(RichText::new("FILE").small().color(MUTED).strong()); });
                    h.col(|ui| { ui.label(RichText::new("REASON").small().color(MUTED).strong()); });
                })
                .body(|body| {
                    body.rows(26.0, rows.len(), |mut row| {
                        let i = row.index();
                        let r = &rows[i];
                        row.set_selected(selected == Some(i));
                        let col = sev_color(r.sev);
                        row.col(|ui| {
                            ui.label(RichText::new(r.sev.label().to_uppercase()).color(col).strong());
                        });
                        row.col(|ui| { ui.label(r.path.display().to_string()); });
                        row.col(|ui| { ui.label(RichText::new(&r.reason).color(MUTED)); });
                        if row.response().clicked() {
                            clicked = Some(i);
                        }
                    });
                });
        });
        if clicked.is_some() {
            self.selected = clicked;
        }
    }

    fn quarantine_ui(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Quarantined files are renamed to .quar and cannot run. Restore puts the file back where it was.").color(MUTED));
        ui.horizontal(|ui| {
            let can = self.qsel.and_then(|i| self.quar.get(i)).is_some();
            if ui.add_enabled(can, egui::Button::new("Restore")).clicked() {
                if let Some(it) = self.qsel.and_then(|i| self.quar.get(i)).cloned() {
                    self.msg = match engine::restore(&it.id) { Ok(()) => "Restored".into(), Err(e) => e };
                    self.quar = engine::q_list();
                    self.qsel = None;
                }
            }
            if ui.add_enabled(can, danger("Delete permanently")).clicked() {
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
                ui.label(RichText::new(&self.msg).color(MUTED));
            }
        });
        let rows = &self.quar;
        let sel = self.qsel;
        let mut clicked = None;
        egui::Frame::new().fill(PANEL).stroke(Stroke::new(1.0, LINE)).corner_radius(14).inner_margin(egui::Margin::symmetric(8, 6)).show(ui, |ui| {
            TableBuilder::new(ui)
                .sense(egui::Sense::click())
                .column(Column::initial(420.0).clip(true))
                .column(Column::remainder().clip(true))
                .header(24.0, |mut h| {
                    h.col(|ui| { ui.label(RichText::new("ORIGINAL PATH").small().color(MUTED).strong()); });
                    h.col(|ui| { ui.label(RichText::new("REASON").small().color(MUTED).strong()); });
                })
                .body(|body| {
                    body.rows(26.0, rows.len(), |mut row| {
                        let i = row.index();
                        row.set_selected(sel == Some(i));
                        row.col(|ui| { ui.label(rows[i].original.display().to_string()); });
                        row.col(|ui| { ui.label(RichText::new(&rows[i].reason).color(MUTED)); });
                        if row.response().clicked() {
                            clicked = Some(i);
                        }
                    });
                });
        });
        if clicked.is_some() {
            self.qsel = clicked;
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _f: &mut eframe::Frame) {
        self.background(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _f: &mut eframe::Frame) {
        // animate only while scanning; otherwise one cheap refresh per second
        ui.ctx().request_repaint_after(if self.running { Duration::from_millis(33) } else { Duration::from_secs(1) });
        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("THUNDER").size(20.0).strong().color(Color32::WHITE));
                ui.label(RichText::new("SCAN").size(20.0).strong().color(CYAN));
                ui.add_space(14.0);
                ui.selectable_value(&mut self.tab, Tab::Scan, "Scan");
                ui.selectable_value(&mut self.tab, Tab::Protection, if self.settings.protect { "Protection · ON" } else { "Protection · OFF" });
                if ui.selectable_value(&mut self.tab, Tab::Quarantine, format!("Quarantine · {}", self.quar.len())).clicked() {
                    self.quar = engine::q_list();
                }
            });
            ui.add_space(6.0);
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Scan => self.scan_ui(ui),
            Tab::Protection => self.protection_ui(ui),
            Tab::Quarantine => self.quarantine_ui(ui),
        });
    }
}

/// `thunderscan --scan <folder>` : console mode (also used for testing).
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

/// `thunderscan --watch <folder>`: headless real-time protection (testing aid).
fn watch_cli(folder: &str) {
    let sh = Shared::new();
    sh.auto_quarantine.store(std::env::var("TS_AUTOQ").is_ok(), Ordering::Relaxed);
    *sh.folders.lock().unwrap() = vec![PathBuf::from(folder)];
    protect::start(sh.clone(), || {});
    let mut sys = sysinfo::System::new().expect("sys");
    let mut last_dl = false;
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let dl = sh.downloading.load(Ordering::Relaxed);
        if dl != last_dl {
            println!("downloading={dl} rss={}MB", protect::own_mem_mb(&mut sys));
            last_dl = dl;
        }
        for e in std::mem::take(&mut *sh.events.lock().unwrap()) {
            match e {
                Event::Info(t) => println!("INFO {t}"),
                Event::Found(f) => println!("FOUND [{}] {} :: {}", f.sev.label(), f.path.display(), f.reason),
                Event::Quarantined(p) => println!("QUARANTINED {}", p.display()),
            }
        }
    }
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 3 && args[1] == "--scan" {
        cli(&args[2]);
        return Ok(());
    }
    if args.len() >= 3 && args[1] == "--watch" {
        watch_cli(&args[2]);
        return Ok(());
    }
    let start_hidden = cfg!(windows) && args.iter().any(|a| a == "--tray");
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_visible(!start_hidden).with_title("ThunderScan").with_inner_size([960.0, 600.0]).with_min_inner_size([760.0, 480.0]),
        multisampling: 0,
        depth_buffer: 0,
        stencil_buffer: 0,
        ..Default::default()
    };
    eframe::run_native("ThunderScan", opts, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

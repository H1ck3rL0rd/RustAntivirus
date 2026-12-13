#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod archive;
mod quarantine;
mod scanner;
mod store;
mod rules_update;
mod startup;
mod theme;
mod virustotal;
mod watcher;
mod yara;

use eframe::egui::{
    self, pos2, vec2, Align, Align2, Button, Color32, CursorIcon, FontId, Layout, Margin, Rect, RichText, Sense,
    Shape, Stroke, Ui,
};
use quarantine::Quarantine;
use scanner::{Ctl, Msg, ScanKind, Severity, Threat, ThreatState};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};
use store::{HistoryEntry, Settings};
use theme::Palette;
use yara::YaraEngine;

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Home,
    Scan,
    Quarantine,
    Updates,
    History,
}

struct ScanState {
    kind_label: String,
    ctl: Arc<Ctl>,
    rx: Receiver<Msg>,
    listing: u64,
    streaming: bool,
    total: u64,
    scanned: u64,
    current: String,
    threats: Vec<Threat>,
    started: Instant,
    paused_total: Duration,
    paused_at: Option<Instant>,
    finished: bool,
    stopped: bool,
    final_secs: u64,
    skipped: u64,
}

impl ScanState {
    fn elapsed(&self) -> u64 {
        if self.finished {
            return self.final_secs;
        }
        let paused = self.paused_total + self.paused_at.map(|p| p.elapsed()).unwrap_or_default();
        self.started.elapsed().saturating_sub(paused).as_secs()
    }

    fn open_threats(&self) -> usize {
        self.threats.iter().filter(|t| t.state == ThreatState::Open).count()
    }
}

enum Act {
    TogglePause,
    Stop,
    NewScan,
    Quarantine(usize),
    Ignore(usize),
    QuarantineAll,
    IgnoreAll,
}

struct App {
    data_dir: PathBuf,
    settings: Settings,
    applied_dark: Option<bool>,
    tab: Tab,
    scan: Option<ScanState>,
    hashes: Arc<HashSet<String>>,
    yara: Arc<YaraEngine>,
    quarantine: Quarantine,
    history: Vec<HistoryEntry>,
    update_rx: Option<Receiver<Result<usize, String>>>,
    update_msg: String,
    last_auto: Option<Instant>,
    notice: String,
    confirm_delete: Option<String>,
    toast: Option<Toast>,
    watcher: Option<watcher::Watcher>,
    watcher_dirty: bool,
    watcher_error: Option<String>,
    live_tx: std::sync::mpsc::Sender<Threat>,
    live_rx: Receiver<Threat>,
    /// Threats found by live protection (newest last).
    live_alerts: Vec<Threat>,
    rules_rx: Option<Receiver<Result<usize, String>>>,
    rules_msg: String,
    vt: Option<virustotal::VtClient>,
    vt_state: HashMap<String, VtState>,
    /// Hashes learned from VirusTotal during this run (the file `learned.txt` holds all of them).
    vt_learned: usize,
    vt_msg: String,
}

enum VtState {
    Pending,
    Done(virustotal::Vt),
    Failed(String, Instant),
}

/// A short message shown in the bottom-right corner for a few seconds.
struct Toast {
    text: String,
    error: bool,
    shown: Instant,
}

fn main() -> eframe::Result<()> {
    // window and taskbar icon (the .exe file icon itself is embedded by build.rs on Windows)
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1040.0, 700.0])
        .with_min_inner_size([780.0, 540.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(icon);
    }
    let opts = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native("Vigil Antivirus", opts, Box::new(|_cc| Ok(Box::new(App::new()))))
}

// ---------- small drawing helpers ----------

fn paint_shield(painter: &egui::Painter, c: egui::Pos2, s: f32, color: Color32) {
    let pts = [
        (0.0, -1.0),
        (0.8, -0.72),
        (0.8, 0.1),
        (0.5, 0.62),
        (0.0, 1.0),
        (-0.5, 0.62),
        (-0.8, 0.1),
        (-0.8, -0.72),
    ]
    .iter()
    .map(|(x, y)| pos2(c.x + x * s, c.y + y * s))
    .collect();
    painter.add(Shape::convex_polygon(pts, color, Stroke::NONE));
}

fn primary(ui: &mut Ui, p: &Palette, text: &str) -> egui::Response {
    ui.add(
        Button::new(RichText::new(text).color(p.on_accent).strong())
            .fill(p.accent)
            .stroke(Stroke::NONE)
            .rounding(8.0)
            .min_size(vec2(0.0, 36.0)),
    )
}

fn ghost(ui: &mut Ui, p: &Palette, text: &str) -> egui::Response {
    ui.add(
        Button::new(RichText::new(text).color(p.text))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::new(1.0_f32, p.border))
            .rounding(8.0)
            .min_size(vec2(0.0, 36.0)),
    )
}

fn danger(ui: &mut Ui, p: &Palette, text: &str) -> egui::Response {
    ui.add(
        Button::new(RichText::new(text).color(p.bad_fg))
            .fill(Color32::TRANSPARENT)
            .stroke(Stroke::new(1.0_f32, p.bad_fg))
            .rounding(8.0)
            .min_size(vec2(0.0, 36.0)),
    )
}

fn card<R>(ui: &mut Ui, p: &Palette, margin: f32, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(12.0)
        .inner_margin(Margin::same(margin))
        .show(ui, add)
        .inner
}

fn chip(ui: &mut Ui, p: &Palette, sev: Severity) {
    let (bg, fg) = match sev {
        Severity::High => (p.bad_bg, p.bad_fg),
        Severity::Medium => (p.warn_bg, p.warn_fg),
        Severity::Low => (p.neutral_bg, p.neutral_fg),
    };
    egui::Frame::none()
        .fill(bg)
        .rounding(99.0)
        .inner_margin(Margin::symmetric(10.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(sev.label()).size(12.0).strong().color(fg));
        });
}

fn stat_card(ui: &mut Ui, p: &Palette, label: &str, value: String, color: Color32) {
    egui::Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(8.0)
        .inner_margin(Margin::symmetric(16.0, 12.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(label).size(12.0).color(p.muted));
            ui.label(RichText::new(value).monospace().size(20.0).color(color));
        });
}

fn progress_bar(ui: &mut Ui, p: &Palette, frac: f32) {
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 10.0), Sense::hover());
    ui.painter().rect_filled(rect, 5.0, p.track);
    if frac > 0.0 {
        let mut fill = rect;
        fill.set_width((rect.width() * frac.clamp(0.0, 1.0)).max(10.0));
        ui.painter().rect_filled(fill, 5.0, p.accent);
    }
}

fn tile(ui: &mut Ui, p: &Palette, w: f32, h: f32, icon: &str, tint: (Color32, Color32), title: &str, desc: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(w, h), Sense::click());
    let hover = resp.hovered();
    let painter = ui.painter();
    painter.rect(rect, 12.0, p.card, Stroke::new(1.0_f32, if hover { p.accent } else { p.border }));
    let icon_rect = Rect::from_min_size(rect.min + vec2(20.0, 20.0), vec2(44.0, 44.0));
    painter.rect_filled(icon_rect, 10.0, tint.0);
    painter.text(icon_rect.center(), Align2::CENTER_CENTER, icon, FontId::proportional(22.0), tint.1);
    painter.text(rect.min + vec2(20.0, 78.0), Align2::LEFT_TOP, title, FontId::proportional(17.0), p.text);
    let galley = painter.layout(desc.to_string(), FontId::proportional(13.0), p.muted, w - 40.0);
    painter.galley(rect.min + vec2(20.0, 104.0), galley, p.muted);
    if hover {
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    resp
}

/// Keep the end of a long path (the file name matters most).
fn tail(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n <= max {
        s.to_string()
    } else {
        format!("...{}", s.chars().skip(n - (max - 3)).collect::<String>())
    }
}

fn fmt_time(secs: u64) -> String {
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

// ---------- app ----------

impl App {
    fn new() -> Self {
        let data_dir = store::data_dir();
        let settings = Settings::load(&data_dir);
        let history = store::load_history(&data_dir);
        let hashes = Arc::new(scanner::load_hashes(&data_dir));
        let yara = Arc::new(YaraEngine::load(&YaraEngine::default_dirs(&data_dir)));
        let quarantine = Quarantine::load(data_dir.join("quarantine"));
        let (live_tx, live_rx) = channel();
        Self {
            data_dir,
            settings,
            applied_dark: None,
            tab: Tab::Home,
            scan: None,
            hashes,
            yara,
            quarantine,
            history,
            update_rx: None,
            update_msg: String::new(),
            last_auto: None,
            notice: String::new(),
            confirm_delete: None,
            toast: None,
            watcher: None,
            watcher_dirty: true,
            watcher_error: None,
            live_tx,
            live_rx,
            live_alerts: Vec::new(),
            rules_rx: None,
            rules_msg: String::new(),
            vt: None,
            vt_state: HashMap::new(),
            vt_learned: 0,
            vt_msg: String::new(),
        }
    }

    fn pal(&self) -> Palette {
        if self.settings.dark {
            Palette::dark()
        } else {
            Palette::light()
        }
    }

    fn scanning(&self) -> bool {
        self.scan.as_ref().map_or(false, |s| !s.finished)
    }

    fn start_scan(&mut self, kind: ScanKind, ctx: &egui::Context) {
        if self.scanning() {
            self.tab = Tab::Scan;
            return;
        }
        let ctl = Arc::new(Ctl { pause: Default::default(), stop: Default::default() });
        let (tx, rx) = channel();
        scanner::spawn(kind.clone(), self.hashes.clone(), self.yara.clone(), ctl.clone(), tx, ctx.clone(), self.quarantine.dir.clone());
        self.scan = Some(ScanState {
            kind_label: kind.label().to_string(),
            ctl,
            rx,
            listing: 0,
            streaming: false,
            total: 0,
            scanned: 0,
            current: String::new(),
            threats: Vec::new(),
            started: Instant::now(),
            paused_total: Duration::ZERO,
            paused_at: None,
            finished: false,
            stopped: false,
            final_secs: 0,
            skipped: 0,
        });
        self.tab = Tab::Scan;
    }

    fn poll_scan(&mut self) {
        let mut done: Option<HistoryEntry> = None;
        if let Some(s) = self.scan.as_mut() {
            while let Ok(m) = s.rx.try_recv() {
                match m {
                    Msg::Listing(n) => s.listing = n,
                    Msg::Streaming => s.streaming = true,
                    Msg::Total(n) => {
                        s.total = n;
                        s.listing = n;
                    }
                    Msg::Progress { current, scanned } => {
                        s.current = current;
                        s.scanned = scanned;
                    }
                    Msg::Threat(t) => s.threats.push(t),
                    Msg::Done { scanned, stopped, secs, skipped } => {
                        s.skipped = skipped;
                        s.scanned = scanned;
                        s.finished = true;
                        s.stopped = stopped;
                        s.final_secs = secs;
                        s.paused_at = None;
                        done = Some(HistoryEntry {
                            time: store::now_string(),
                            kind: s.kind_label.clone(),
                            files: scanned,
                            threats: s.threats.len() as u64,
                            secs,
                            stopped,
                        });
                    }
                }
            }
        }
        if let Some(h) = done {
            self.history.push(h);
            store::save_history(&self.data_dir, &self.history);
        }
    }

    fn reload_hashes(&mut self) {
        self.hashes = Arc::new(scanner::load_hashes(&self.data_dir));
        self.watcher_dirty = true;
    }

    /// (Re)start live protection with the current hash list and rules.
    fn sync_watcher(&mut self, ctx: &egui::Context) {
        self.watcher_dirty = false;
        self.watcher = None;
        self.watcher_error = None;
        if !self.settings.realtime {
            return;
        }
        let home = dirs::home_dir();
        let mut dirs_to_watch: Vec<(PathBuf, bool)> = Vec::new();
        if let Some(d) = dirs::download_dir().or_else(|| home.as_ref().map(|h| h.join("Downloads"))) {
            dirs_to_watch.push((d, true));
        }
        if let Some(d) = dirs::desktop_dir().or_else(|| home.as_ref().map(|h| h.join("Desktop"))) {
            dirs_to_watch.push((d, true));
        }
        if cfg!(windows) {
            if let Some(a) = dirs::data_dir() {
                dirs_to_watch.push((a.join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("Startup"), false));
            }
        }
        match watcher::start(dirs_to_watch, self.hashes.clone(), self.yara.clone(), self.quarantine.dir.clone(), self.live_tx.clone(), ctx.clone()) {
            Ok(w) => self.watcher = Some(w),
            Err(e) => self.watcher_error = Some(e),
        }
    }

    fn poll_live(&mut self, ctx: &egui::Context) {
        while let Ok(t) = self.live_rx.try_recv() {
            if self.live_alerts.iter().any(|a| a.path == t.path && a.state == ThreatState::Open) {
                continue;
            }
            let name = t.path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            self.show_toast(format!("Live protection: {} found in {name}", t.severity.label()), true);
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(egui::UserAttentionType::Informational));
            self.live_alerts.push(t);
            if self.live_alerts.len() > 50 {
                self.live_alerts.remove(0);
            }
        }
    }

    fn quarantine_live(&mut self, i: usize) {
        if let Some(t) = self.live_alerts.get_mut(i) {
            match self.quarantine.add(&t.path, &t.reason, t.sha256.as_deref()) {
                Ok(()) => t.state = ThreatState::Quarantined,
                Err(e) => {
                    t.state = ThreatState::Failed;
                    t.error = Some(e);
                }
            }
        }
    }

    /// Learning mode: ask VirusTotal about suspicious files and learn from the answers.
    fn vt_tick(&mut self, ctx: &egui::Context) {
        let active = self.settings.learning && !self.settings.vt_key.trim().is_empty();
        if !active {
            self.vt = None;
            return;
        }
        let key = self.settings.vt_key.trim().to_string();
        if self.vt.as_ref().map_or(true, |c| c.key != key) {
            self.vt = Some(virustotal::VtClient::spawn(virustotal::api_base(), key, virustotal::GAP, ctx.clone()));
            self.vt_state.retain(|_, v| matches!(v, VtState::Done(_)));
        }
        // 1. answers
        let mut answers = Vec::new();
        if let Some(c) = &self.vt {
            while let Ok(a) = c.rx.try_recv() {
                answers.push(a);
            }
        }
        let mut learned_any = false;
        for (sha, res) in answers {
            match res {
                Ok(v) => {
                    if v.is_malware() {
                        for t in self.scan.iter_mut().flat_map(|s| s.threats.iter_mut()).chain(self.live_alerts.iter_mut()) {
                            if t.sha256.as_deref() == Some(sha.as_str()) && t.severity < Severity::High {
                                t.severity = Severity::High;
                            }
                        }
                        if store::append_learned_hash(&self.data_dir, &sha) {
                            self.vt_learned += 1;
                            learned_any = true;
                        }
                    }
                    self.vt_state.insert(sha, VtState::Done(v));
                }
                Err(e) => {
                    if e.contains("API key") {
                        self.vt_msg = e.clone();
                        self.settings.learning = false;
                        self.settings.save(&self.data_dir);
                    }
                    self.vt_state.insert(sha, VtState::Failed(e, Instant::now()));
                }
            }
        }
        if learned_any {
            self.reload_hashes();
            self.show_toast("Learned a new threat from VirusTotal", false);
        }
        // 2. new questions (only suspicious findings; known-bad hashes need no second opinion)
        self.vt_state.retain(|_, v| !matches!(v, VtState::Failed(_, at) if at.elapsed() > Duration::from_secs(600)));
        let mut wanted: Vec<String> = Vec::new();
        for t in self.scan.iter().flat_map(|s| s.threats.iter()).chain(self.live_alerts.iter()) {
            if t.severity < Severity::High && t.state == ThreatState::Open {
                if let Some(sha) = &t.sha256 {
                    if !self.vt_state.contains_key(sha) && !wanted.contains(sha) {
                        wanted.push(sha.clone());
                    }
                }
            }
        }
        if let Some(c) = &self.vt {
            for sha in wanted {
                c.ask(&sha);
                self.vt_state.insert(sha, VtState::Pending);
            }
        }
    }

    /// Text shown under a finding when learning mode has something to say about it.
    fn vt_label(&self, sha: &Option<String>) -> Option<String> {
        if !self.settings.learning {
            return None;
        }
        match self.vt_state.get(sha.as_ref()?)? {
            VtState::Pending => Some("VirusTotal: checking...".to_string()),
            VtState::Done(v) => Some(v.label()),
            VtState::Failed(e, _) => Some(e.clone()),
        }
    }

    fn start_rules_download(&mut self) {
        if self.rules_rx.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let dir = self.data_dir.clone();
        std::thread::spawn(move || {
            let _ = tx.send(rules_update::download_rules(rules_update::DEFAULT_RULES_URL, &dir));
        });
        self.rules_rx = Some(rx);
        self.rules_msg = "Downloading community rules...".to_string();
    }

    fn poll_rules(&mut self) {
        let Some(rx) = &self.rules_rx else { return };
        if let Ok(res) = rx.try_recv() {
            self.rules_rx = None;
            match res {
                Ok(n) => {
                    self.reload_yara();
                    self.rules_msg = format!("Community rules installed ({n} file(s)). {} rules active.", self.yara.rule_count);
                }
                Err(e) => self.rules_msg = e,
            }
        }
    }

    fn reload_yara(&mut self) {
        self.yara = Arc::new(YaraEngine::load(&YaraEngine::default_dirs(&self.data_dir)));
        self.watcher_dirty = true;
    }

    fn show_toast(&mut self, text: impl Into<String>, error: bool) {
        self.toast = Some(Toast { text: text.into(), error, shown: Instant::now() });
    }

    /// Ask for a hash file, add its valid SHA-256 hashes to `hashes.txt` and to the in-memory set right away.
    fn import_hashes_dialog(&mut self) {
        let Some(f) = rfd::FileDialog::new()
            .add_filter("Hash lists", &["txt", "csv", "list", "sha256"])
            .add_filter("All files", &["*"])
            .pick_file()
        else {
            return;
        };
        match store::import_hash_file(&f, &self.data_dir, &self.hashes) {
            Ok(out) => {
                // update the active set immediately (copy-on-write: a running scan keeps its own snapshot)
                Arc::make_mut(&mut self.hashes).extend(out.new_hashes.iter().cloned());
                let msg = out.message();
                self.update_msg = msg.clone();
                self.show_toast(msg, false);
            }
            Err(e) => {
                self.update_msg = e.clone();
                self.show_toast(e, true);
            }
        }
    }

    fn draw_toast(&mut self, ctx: &egui::Context, p: &Palette) {
        let Some(t) = &self.toast else { return };
        if t.shown.elapsed() > Duration::from_secs(7) {
            self.toast = None;
            return;
        }
        let (bg, fg) = if t.error { (p.bad_bg, p.bad_fg) } else { (p.ok_bg, p.ok_fg) };
        let text = t.text.clone();
        egui::Area::new(egui::Id::new("toast"))
            .anchor(Align2::RIGHT_BOTTOM, vec2(-20.0, -20.0))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(bg)
                    .stroke(Stroke::new(1.0_f32, fg))
                    .rounding(10.0)
                    .inner_margin(Margin::symmetric(16.0, 12.0))
                    .show(ui, |ui| {
                        ui.set_max_width(420.0);
                        ui.label(RichText::new(text).color(fg).strong());
                    });
            });
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    fn start_update(&mut self, auto: bool) {
        if self.update_rx.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let url = self.settings.hash_url.clone();
        let key = self.settings.auth_key.clone();
        let dir = self.data_dir.clone();
        std::thread::spawn(move || {
            let _ = tx.send(store::download_hashes(&url, &key, &dir));
        });
        self.update_rx = Some(rx);
        self.update_msg = if auto { "Auto-update running...".into() } else { "Downloading...".into() };
    }

    /// Download the list every few minutes while the app is open.
    fn maybe_auto_update(&mut self) {
        if !self.settings.auto_update || self.update_rx.is_some() {
            return;
        }
        if self.settings.hash_url.contains("{key}") && self.settings.auth_key.trim().is_empty() {
            return;
        }
        let every = Duration::from_secs(self.settings.auto_minutes.max(5) as u64 * 60);
        if self.last_auto.map_or(true, |t| t.elapsed() >= every) {
            self.last_auto = Some(Instant::now());
            self.start_update(true);
        }
    }

    fn poll_update(&mut self) {
        let Some(rx) = &self.update_rx else { return };
        if let Ok(res) = rx.try_recv() {
            self.update_rx = None;
            match res {
                Ok(n) => {
                    self.reload_hashes();
                    self.settings.last_update = store::now_string();
                    self.settings.save(&self.data_dir);
                    self.update_msg = format!("Updated {}: {n} new hashes added.", store::now_string());
                }
                Err(e) => self.update_msg = e,
            }
        }
    }

    fn apply_acts(&mut self, acts: Vec<Act>) {
        for act in acts {
            match act {
                Act::TogglePause => {
                    if let Some(s) = self.scan.as_mut() {
                        let now_paused = !s.ctl.pause.load(Relaxed);
                        s.ctl.pause.store(now_paused, Relaxed);
                        if now_paused {
                            s.paused_at = Some(Instant::now());
                        } else if let Some(t) = s.paused_at.take() {
                            s.paused_total += t.elapsed();
                        }
                    }
                }
                Act::Stop => {
                    if let Some(s) = self.scan.as_ref() {
                        s.ctl.stop.store(true, Relaxed);
                        s.ctl.pause.store(false, Relaxed);
                    }
                }
                Act::NewScan => self.scan = None,
                Act::Quarantine(i) => self.quarantine_threat(i),
                Act::Ignore(i) => {
                    if let Some(t) = self.scan.as_mut().and_then(|s| s.threats.get_mut(i)) {
                        t.state = ThreatState::Ignored;
                    }
                }
                Act::QuarantineAll => {
                    let n = self.scan.as_ref().map_or(0, |s| s.threats.len());
                    for i in 0..n {
                        if self.scan.as_ref().map_or(false, |s| s.threats[i].state == ThreatState::Open) {
                            self.quarantine_threat(i);
                        }
                    }
                }
                Act::IgnoreAll => {
                    if let Some(s) = self.scan.as_mut() {
                        for t in s.threats.iter_mut().filter(|t| t.state == ThreatState::Open) {
                            t.state = ThreatState::Ignored;
                        }
                    }
                }
            }
        }
    }

    fn quarantine_threat(&mut self, i: usize) {
        if let Some(t) = self.scan.as_mut().and_then(|s| s.threats.get_mut(i)) {
            match self.quarantine.add(&t.path, &t.reason, t.sha256.as_deref()) {
                Ok(()) => t.state = ThreatState::Quarantined,
                Err(e) => {
                    t.state = ThreatState::Failed;
                    t.error = Some(e);
                }
            }
        }
    }

    // ---------- screens ----------

    fn top_bar(&mut self, ctx: &egui::Context, p: &Palette) {
        egui::TopBottomPanel::top("top")
            .exact_height(60.0)
            .frame(
                egui::Frame::none()
                    .fill(p.topbar)
                    .inner_margin(Margin::symmetric(24.0, 0.0))
                    .stroke(Stroke::new(1.0_f32, p.border)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let (r, _) = ui.allocate_exact_size(vec2(24.0, 26.0), Sense::hover());
                    paint_shield(ui.painter(), r.center(), 11.0, p.accent);
                    ui.label(RichText::new("Vigil").size(18.0).strong());
                    ui.add_space(24.0);
                    let tabs = [
                        (Tab::Home, "Home"),
                        (Tab::Scan, "Scan"),
                        (Tab::Quarantine, "Quarantine"),
                        (Tab::Updates, "Updates"),
                        (Tab::History, "History"),
                    ];
                    for (tab, label) in tabs {
                        let active = self.tab == tab;
                        let text = RichText::new(label).size(14.0).color(if active { p.accent } else { p.muted });
                        let r = ui.add(Button::new(text).frame(false).min_size(vec2(0.0, 58.0)));
                        if active {
                            let y = r.rect.bottom();
                            ui.painter().line_segment(
                                [pos2(r.rect.left() + 4.0, y), pos2(r.rect.right() - 4.0, y)],
                                Stroke::new(3.0_f32, p.accent),
                            );
                        }
                        if r.clicked() {
                            self.tab = tab;
                        }
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let label = if self.settings.dark { "\u{2600}  Light" } else { "\u{1F319}  Dark" };
                        if ghost(ui, p, label).on_hover_text("Switch between light and dark").clicked() {
                            self.settings.dark = !self.settings.dark;
                            self.settings.save(&self.data_dir);
                        }
                    });
                });
            });
    }

    fn live_card(&mut self, ui: &mut Ui, p: &Palette) {
        let mut toggled = false;
        let mut quarantine: Option<usize> = None;
        let mut dismiss: Option<usize> = None;
        let vt_labels: Vec<Option<String>> = self.live_alerts.iter().map(|t| self.vt_label(&t.sha256)).collect();
        card(ui, p, 14.0, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if ui.checkbox(&mut self.settings.realtime, "Live protection").changed() {
                    toggled = true;
                }
                let status = if let Some(w) = &self.watcher {
                    format!("Watching {} folder(s) while Vigil is open.", w.dirs.len())
                } else if let Some(e) = &self.watcher_error {
                    format!("Not running: {e}")
                } else {
                    "Off".to_string()
                };
                ui.label(RichText::new(status).size(12.0).color(p.muted));
            });
            for (i, t) in self.live_alerts.iter().enumerate().rev().take(5) {
                ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    chip(ui, p, t.severity);
                    ui.label(RichText::new(tail(&t.path.display().to_string(), 46)).monospace().size(12.5));
                    ui.label(RichText::new(&t.reason).size(12.5));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| match t.state {
                        ThreatState::Open => {
                            if primary(ui, p, "Quarantine").clicked() {
                                quarantine = Some(i);
                            }
                            if ghost(ui, p, "Dismiss").clicked() {
                                dismiss = Some(i);
                            }
                        }
                        ThreatState::Quarantined => {
                            ui.label(RichText::new("Quarantined").color(p.ok_fg));
                        }
                        ThreatState::Ignored => {
                            ui.label(RichText::new("Dismissed").color(p.muted));
                        }
                        ThreatState::Failed => {
                            ui.label(RichText::new(t.error.clone().unwrap_or("Failed".into())).color(p.bad_fg));
                        }
                    });
                });
                if let Some(l) = vt_labels.get(i).and_then(|l| l.as_ref()) {
                    ui.label(RichText::new(l).size(11.5).color(p.muted));
                }
                });
            }
        });
        if toggled {
            self.settings.save(&self.data_dir);
            self.watcher_dirty = true;
        }
        if let Some(i) = quarantine {
            self.quarantine_live(i);
        }
        if let Some(i) = dismiss {
            if let Some(t) = self.live_alerts.get_mut(i) {
                t.state = ThreatState::Ignored;
            }
        }
    }

    fn home(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette) {
        let unresolved = self.scan.as_ref().map_or(0, |s| s.open_threats()) + self.live_alerts.iter().filter(|t| t.state == ThreatState::Open).count();
        let scanning = self.scanning();
        let (bg, fg, icon, title) = if scanning {
            (p.warn_bg, p.warn_fg, "\u{1F50D}", "Scan in progress".to_string())
        } else if unresolved > 0 {
            (p.warn_bg, p.warn_fg, "\u{26A0}", format!("{unresolved} threat(s) need your attention"))
        } else if self.history.is_empty() {
            (p.warn_bg, p.warn_fg, "\u{26A0}", "No scan yet. Run a quick scan to check your device.".to_string())
        } else {
            (p.ok_bg, p.ok_fg, "\u{2714}", "Your device is protected".to_string())
        };
        let last = self.history.last().map(|h| format!("Last scan {}", h.time)).unwrap_or_default();

        let mut go_scan = false;
        egui::Frame::none().fill(bg).rounding(10.0).inner_margin(Margin::symmetric(20.0, 14.0)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(icon).size(20.0).color(fg));
                ui.label(RichText::new(title).size(15.0).strong().color(fg));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if scanning || unresolved > 0 {
                        if ui.add(Button::new(RichText::new("Review").color(fg).strong()).frame(false)).clicked() {
                            go_scan = true;
                        }
                    } else {
                        ui.label(RichText::new(last).size(13.0).color(fg));
                    }
                });
            });
        });
        if go_scan {
            self.tab = Tab::Scan;
        }

        ui.add_space(10.0);
        self.live_card(ui, p);
        ui.add_space(6.0);
        let gap = 16.0;
        ui.spacing_mut().item_spacing = vec2(gap, gap);
        let w = (ui.available_width() - gap * 2.0) / 3.0;
        let h = 150.0;
        let q_desc = format!("{} item(s) held safely. Restore or delete them.", self.quarantine.items.len());
        let u_desc = format!("{} known threat hashes loaded.", self.hashes.len());
        let h_desc = format!("{} past scan(s). See what was found and when.", self.history.len());
        let tiles: [(&str, &str, String); 6] = [
            ("\u{26A1}", "Quick scan", "Checks Downloads, Desktop, temp files and startup items.".to_string()),
            ("\u{1F50D}", "Full scan", "Every file on every drive. Takes longer, finds the most.".to_string()),
            ("\u{1F4C1}", "Custom scan", "Pick a folder or a USB drive and scan only that.".to_string()),
            ("\u{1F4E6}", "Quarantine", q_desc),
            ("\u{1F504}", "Updates", u_desc),
            ("\u{1F551}", "History", h_desc),
        ];
        let mut clicked: Option<usize> = None;
        for row in 0..2 {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for col in 0..3 {
                    let i = row * 3 + col;
                    let (icon, title, desc) = &tiles[i];
                    if tile(ui, p, w, h, icon, p.tints[i], title, desc).clicked() {
                        clicked = Some(i);
                    }
                }
            });
        }
        match clicked {
            Some(0) => self.start_scan(ScanKind::Quick, ctx),
            Some(1) => self.start_scan(ScanKind::Full, ctx),
            Some(2) => {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    self.start_scan(ScanKind::Custom(dir), ctx);
                }
            }
            Some(3) => self.tab = Tab::Quarantine,
            Some(4) => self.tab = Tab::Updates,
            Some(5) => self.tab = Tab::History,
            _ => {}
        }
        if !self.notice.is_empty() {
            ui.label(RichText::new(&self.notice).color(p.muted));
        }
    }

    fn scan_idle(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette) {
        ui.vertical_centered(|ui| {
            ui.add_space(70.0);
            ui.label(RichText::new("Start a scan").size(28.0).strong());
            ui.label(RichText::new("Choose what to check.").size(14.0).color(p.muted));
            ui.add_space(18.0);
        });
        let total = 3.0 * 130.0 + 2.0 * 12.0;
        ui.horizontal(|ui| {
            ui.add_space(((ui.available_width() - total) / 2.0).max(0.0));
            if primary(ui, p, "  Quick scan  ").clicked() {
                self.start_scan(ScanKind::Quick, ctx);
            }
            if ghost(ui, p, "  Full scan  ").clicked() {
                self.start_scan(ScanKind::Full, ctx);
            }
            if ghost(ui, p, "  Choose folder  ").clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    self.start_scan(ScanKind::Custom(dir), ctx);
                }
            }
        });
    }

    fn scan_console(&mut self, ui: &mut Ui, p: &Palette) {
        let mut acts: Vec<Act> = Vec::new();
        let Some(s) = self.scan.as_ref() else { return };
        let paused = s.ctl.pause.load(Relaxed);
        let title = if !s.finished {
            if paused {
                format!("{} paused", s.kind_label)
            } else {
                format!("{} in progress", s.kind_label)
            }
        } else if s.stopped {
            format!("{} stopped", s.kind_label)
        } else {
            format!("{} complete", s.kind_label)
        };

        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(24.0, 26.0), Sense::hover());
            paint_shield(ui.painter(), r.center(), 11.0, p.accent);
            ui.label(RichText::new(title).size(17.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if s.finished {
                    if primary(ui, p, "New scan").clicked() {
                        acts.push(Act::NewScan);
                    }
                } else {
                    if danger(ui, p, "Stop").clicked() {
                        acts.push(Act::Stop);
                    }
                    if ghost(ui, p, if paused { "Resume" } else { "Pause" }).clicked() {
                        acts.push(Act::TogglePause);
                    }
                }
            });
        });

        // progress
        let counting = s.total == 0 && !s.finished && !s.streaming;
        let frac = if s.total > 0 { s.scanned as f32 / s.total as f32 } else if s.finished { 1.0 } else { 0.0 };
        ui.horizontal(|ui| {
            let text = if s.streaming && !s.finished && s.current.is_empty() {
                "Scanning...".to_string()
            } else if counting {
                format!("Counting files... {}", s.listing)
            } else if s.finished {
                "Finished".to_string()
            } else {
                s.current.clone()
            };
            let w = ui.available_width() - 70.0;
            ui.scope(|ui| {
                ui.set_width(w.max(100.0));
                ui.add(egui::Label::new(RichText::new(text).monospace().size(12.5).color(p.muted)).truncate());
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let pct = if s.streaming && !s.finished { "...".to_string() } else { format!("{:.0}%", frac * 100.0) };
                ui.label(RichText::new(pct).strong().color(p.accent));
            });
        });
        progress_bar(ui, p, frac);

        // stats
        let elapsed = s.elapsed();
        let speed = if elapsed > 0 { s.scanned / elapsed } else { s.scanned };
        let threats = s.threats.len();
        ui.columns(4, |c| {
            stat_card(&mut c[0], p, "Files scanned", s.scanned.to_string(), p.text);
            stat_card(&mut c[1], p, "Threats found", threats.to_string(), if threats > 0 { p.bad_fg } else { p.ok_fg });
            stat_card(&mut c[2], p, "Elapsed", fmt_time(elapsed), p.text);
            stat_card(&mut c[3], p, "Speed", format!("{speed} files/s"), p.text);
        });

        if s.finished && s.skipped > 0 {
            ui.label(
                RichText::new(format!("{} files could not be checked (in use, no permission, or larger than 256 MB).", s.skipped))
                    .size(12.0)
                    .color(p.muted),
            );
        }

        // threats table
        ui.label(
            RichText::new(if s.finished { "Threats found" } else { "Threats found so far" })
                .size(14.0)
                .strong(),
        );
        let table_h = (ui.available_height() - 58.0).max(80.0);
        card(ui, p, 14.0, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(table_h - 28.0);
            if s.threats.is_empty() {
                ui.label(RichText::new(if s.finished { "Nothing suspicious found." } else { "Nothing found yet." }).color(p.muted));
                return;
            }
            egui::ScrollArea::vertical().max_height(table_h - 28.0).auto_shrink([false, false]).show(ui, |ui| {
                egui::Grid::new("threats").num_columns(4).spacing([18.0, 12.0]).show(ui, |ui| {
                    for h in ["Severity", "File", "Reason", "Action"] {
                        ui.label(RichText::new(h).size(12.0).color(p.muted));
                    }
                    ui.end_row();
                    for (i, t) in s.threats.iter().enumerate() {
                        chip(ui, p, t.severity);
                        ui.scope(|ui| {
                            ui.set_width(290.0);
                            ui.label(RichText::new(tail(&t.path.display().to_string(), 38)).monospace().size(12.5));
                        });
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&t.reason).size(13.0));
                            if let Some(l) = self.vt_label(&t.sha256) {
                                ui.label(RichText::new(l).size(11.5).color(p.muted));
                            }
                        });
                        ui.horizontal(|ui| match t.state {
                            ThreatState::Open => {
                                if primary(ui, p, "Quarantine").clicked() {
                                    acts.push(Act::Quarantine(i));
                                }
                                if ghost(ui, p, "Ignore").clicked() {
                                    acts.push(Act::Ignore(i));
                                }
                            }
                            ThreatState::Quarantined => {
                                ui.label(RichText::new("Quarantined").color(p.ok_fg));
                            }
                            ThreatState::Ignored => {
                                ui.label(RichText::new("Ignored").color(p.muted));
                            }
                            ThreatState::Failed => {
                                ui.label(RichText::new(t.error.clone().unwrap_or("Failed".into())).color(p.bad_fg));
                            }
                        });
                        ui.end_row();
                    }
                });
            });
        });

        if s.open_threats() > 0 {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if primary(ui, p, "Quarantine all").clicked() {
                    acts.push(Act::QuarantineAll);
                }
                if ghost(ui, p, "Ignore all").clicked() {
                    acts.push(Act::IgnoreAll);
                }
            });
        }
        self.apply_acts(acts);
    }

    fn quarantine_tab(&mut self, ui: &mut Ui, p: &Palette) {
        ui.label(RichText::new("Quarantine").size(22.0).strong());
        ui.label(RichText::new("Files held here cannot run. Restore a file if it was a false alarm.").color(p.muted));
        if self.quarantine.items.is_empty() {
            card(ui, p, 20.0, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Nothing in quarantine.").color(p.muted));
            });
            return;
        }
        let mut restore: Option<usize> = None;
        let mut delete: Option<usize> = None;
        let mut ask_delete: Option<String> = None;
        let mut cancel_delete = false;
        for (i, it) in self.quarantine.items.iter().enumerate() {
            card(ui, p, 14.0, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        let name = PathBuf::from(&it.original)
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| it.original.clone());
                        ui.label(RichText::new(name).size(15.0).strong());
                        ui.label(RichText::new(&it.original).monospace().size(12.0).color(p.muted));
                        ui.label(RichText::new(format!("{}  |  {}  |  {} KB", it.reason, it.time, it.size / 1024)).size(12.0).color(p.muted));
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if self.confirm_delete == Some(it.id.clone()) {
                            if danger(ui, p, "Yes, delete forever").clicked() {
                                delete = Some(i);
                            }
                            if ghost(ui, p, "Cancel").clicked() {
                                cancel_delete = true;
                            }
                        } else if danger(ui, p, "Delete").clicked() {
                            ask_delete = Some(it.id.clone());
                        }
                        if ghost(ui, p, "Restore").clicked() {
                            restore = Some(i);
                        }
                    });
                });
            });
        }
        if let Some(i) = restore {
            self.notice = match self.quarantine.restore(i) {
                Ok(p) => format!("Restored to {}", p.display()),
                Err(e) => format!("Restore failed: {e}"),
            };
        }
        if ask_delete.is_some() {
            self.confirm_delete = ask_delete;
        }
        if cancel_delete {
            self.confirm_delete = None;
        }
        if let Some(i) = delete {
            self.confirm_delete = None;
            self.notice = match self.quarantine.delete(i) {
                Ok(()) => "File deleted.".to_string(),
                Err(e) => e,
            };
        }
        if !self.notice.is_empty() {
            ui.label(RichText::new(&self.notice).color(p.muted));
        }
    }

    fn updates_tab(&mut self, ui: &mut Ui, p: &Palette) {
        ui.label(RichText::new("Updates").size(22.0).strong());
        ui.label(RichText::new("The scanner compares files against a list of known malware hashes (SHA-256).").color(p.muted));
        let busy = self.update_rx.is_some();
        card(ui, p, 20.0, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("{} hashes loaded", self.hashes.len())).size(18.0).strong());
            let last = if self.settings.last_update.is_empty() { "never".to_string() } else { self.settings.last_update.clone() };
            ui.label(RichText::new(format!("Last update: {last}")).color(p.muted));
            ui.add_space(6.0);
            ui.label(RichText::new("Download URL ({key} is replaced by your Auth-Key). Text or CSV with SHA-256 hashes.").size(12.0).color(p.muted));
            let changed = ui.add(egui::TextEdit::singleline(&mut self.settings.hash_url).desired_width(f32::INFINITY)).changed();
            if changed {
                self.settings.save(&self.data_dir);
            }
            ui.label(RichText::new("abuse.ch Auth-Key (kept only on this computer)").size(12.0).color(p.muted));
            let key_changed = ui
                .add(egui::TextEdit::singleline(&mut self.settings.auth_key).password(true).desired_width(f32::INFINITY))
                .changed();
            if key_changed {
                self.settings.save(&self.data_dir);
            }
            ui.horizontal(|ui| {
                if ui.checkbox(&mut self.settings.auto_update, "Update automatically while Vigil is open").changed() {
                    self.settings.save(&self.data_dir);
                }
                egui::ComboBox::from_id_salt("auto_minutes")
                    .selected_text(format!("every {} min", self.settings.auto_minutes))
                    .show_ui(ui, |ui| {
                        for m in [5u32, 15, 30, 60] {
                            if ui.selectable_value(&mut self.settings.auto_minutes, m, format!("every {m} min")).changed() {
                                self.settings.save(&self.data_dir);
                            }
                        }
                    });
            });
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, Button::new(RichText::new("Update from internet").color(p.on_accent).strong()).fill(p.accent).rounding(8.0).min_size(vec2(0.0, 36.0))).clicked() {
                    self.start_update(false);
                }
                if ghost(ui, p, "Reset URL").clicked() {
                    self.settings.hash_url = store::DEFAULT_HASH_URL.to_string();
                    self.settings.save(&self.data_dir);
                }
                if ghost(ui, p, "Import hash file...").clicked() {
                    self.import_hashes_dialog();
                }
                if busy {
                    ui.spinner();
                }
            });
            if !self.update_msg.is_empty() {
                ui.label(RichText::new(&self.update_msg).color(p.muted));
            }
        });
        ui.add_space(12.0);
        card(ui, p, 20.0, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Learning mode (VirusTotal)").size(18.0).strong());
            ui.label(
                RichText::new("For suspicious (Medium / Low) findings Vigil asks VirusTotal how many antivirus engines, Malwarebytes among them, flag the file. Only the SHA-256 hash is sent, never the file. If at least 3 engines flag it, Vigil raises it to High and remembers the hash.")
                    .size(12.0)
                    .color(p.muted),
            );
            if ui.checkbox(&mut self.settings.learning, "Learn from VirusTotal").changed() {
                self.vt_msg.clear();
                self.settings.save(&self.data_dir);
            }
            ui.label(RichText::new("VirusTotal API key (free account, kept only on this computer)").size(12.0).color(p.muted));
            if ui.add(egui::TextEdit::singleline(&mut self.settings.vt_key).password(true).desired_width(f32::INFINITY)).changed() {
                self.settings.save(&self.data_dir);
            }
            if self.settings.learning && self.settings.vt_key.trim().is_empty() {
                ui.label(RichText::new("Paste your API key to start learning.").size(12.0).color(p.bad_fg));
            }
            let asked = self.vt_state.values().filter(|v| matches!(v, VtState::Done(_))).count();
            ui.label(RichText::new(format!("{asked} file(s) checked this session, {} threat(s) learned.", self.vt_learned)).size(12.0).color(p.muted));
            if !self.vt_msg.is_empty() {
                ui.label(RichText::new(&self.vt_msg).size(12.0).color(p.bad_fg));
            }
        });
        ui.add_space(12.0);
        card(ui, p, 20.0, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("{} YARA rules loaded", self.yara.rule_count)).size(18.0).strong());
            ui.label(
                RichText::new("Put .yar / .yara files in the \"rules\" folder next to Vigil (or in your Vigil data folder). A match is reported as High.")
                    .size(12.0)
                    .color(p.muted),
            );
            for e in self.yara.errors.iter().take(5) {
                ui.label(RichText::new(e).size(12.0).color(p.bad_fg));
            }
            ui.horizontal(|ui| {
                if ui.add_enabled(self.rules_rx.is_none(), Button::new(RichText::new("Download community rules (YARA-Forge)").color(p.on_accent).strong()).fill(p.accent).rounding(8.0).min_size(vec2(0.0, 32.0))).clicked() {
                    self.start_rules_download();
                }
                if self.rules_rx.is_some() {
                    ui.spinner();
                }
            });
            if !self.rules_msg.is_empty() {
                ui.label(RichText::new(&self.rules_msg).size(12.0).color(p.muted));
            }
            ui.label(RichText::new("Community rules are broad: a match is reported as Medium. Your own rules in the rules folder stay High.").size(12.0).color(p.muted));
            if ghost(ui, p, "Reload rules").clicked() {
                self.reload_yara();
                let msg = format!("{} YARA rules loaded from {} file(s)", self.yara.rule_count, self.yara.file_count);
                self.show_toast(msg, false);
            }
        });
    }

    fn history_tab(&mut self, ui: &mut Ui, p: &Palette) {
        ui.label(RichText::new("History").size(22.0).strong());
        card(ui, p, 16.0, |ui| {
            ui.set_width(ui.available_width());
            if self.history.is_empty() {
                ui.label(RichText::new("No scans yet.").color(p.muted));
                return;
            }
            egui::Grid::new("history").num_columns(5).spacing([28.0, 12.0]).show(ui, |ui| {
                for h in ["When", "Type", "Files", "Threats", "Time"] {
                    ui.label(RichText::new(h).size(12.0).color(p.muted));
                }
                ui.end_row();
                for h in self.history.iter().rev() {
                    ui.label(&h.time);
                    ui.label(if h.stopped { format!("{} (stopped)", h.kind) } else { h.kind.clone() });
                    ui.label(h.files.to_string());
                    ui.label(RichText::new(h.threats.to_string()).color(if h.threats > 0 { p.bad_fg } else { p.ok_fg }));
                    ui.label(fmt_time(h.secs));
                    ui.end_row();
                }
            });
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.applied_dark != Some(self.settings.dark) {
            self.pal().apply(ctx);
            self.applied_dark = Some(self.settings.dark);
        }
        self.poll_scan();
        self.poll_update();
        self.poll_rules();
        if self.watcher_dirty {
            self.sync_watcher(ctx);
        }
        self.poll_live(ctx);
        self.vt_tick(ctx);
        self.maybe_auto_update();
        if self.scanning() || self.update_rx.is_some() || self.rules_rx.is_some() || self.vt_state.values().any(|v| matches!(v, VtState::Pending)) {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if self.settings.auto_update || self.watcher.is_some() {
            ctx.request_repaint_after(Duration::from_secs(20));
        }

        let p = self.pal();
        self.top_bar(ctx, &p);
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(p.bg).inner_margin(Margin::same(28.0)))
            .show(ctx, |ui| match self.tab {
                Tab::Scan => {
                    if self.scan.is_some() {
                        self.scan_console(ui, &p);
                    } else {
                        self.scan_idle(ui, ctx, &p);
                    }
                }
                tab => {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match tab {
                        Tab::Home => self.home(ui, ctx, &p),
                        Tab::Quarantine => self.quarantine_tab(ui, &p),
                        Tab::Updates => self.updates_tab(ui, &p),
                        Tab::History => self.history_tab(ui, &p),
                        Tab::Scan => {}
                    });
                }
            });
        self.draw_toast(ctx, &p);
    }
}

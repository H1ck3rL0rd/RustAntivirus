//! Real-time protection: watches folders, waits until a download is finished, scans it.
//! Memory policy: while a download is in progress there is no limit; when idle the app keeps
//! itself under IDLE_LIMIT_MB by freeing caches and trimming its working set.
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::engine::{self, Finding, Sev};

pub const IDLE_LIMIT_MB: u64 = 100;
const PARTIAL: &[&str] = &["crdownload", "part", "partial", "tmp", "download", "opdownload", "!ut", "aria2"];

#[derive(Clone, Debug)]
pub enum Event {
    Info(String),
    Found(Finding),
    Quarantined(PathBuf),
}

/// State shared between the UI and the protection worker.
pub struct Shared {
    pub enabled: AtomicBool,
    pub auto_quarantine: AtomicBool,
    pub downloading: AtomicBool,
    pub watch_gen: AtomicU64,
    pub folders: Mutex<Vec<PathBuf>>,
    pub events: Mutex<Vec<Event>>,
    pub stop: AtomicBool,
}

impl Shared {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            enabled: AtomicBool::new(true),
            auto_quarantine: AtomicBool::new(true),
            downloading: AtomicBool::new(false),
            watch_gen: AtomicU64::new(1),
            folders: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
        })
    }
    pub fn push(&self, e: Event) {
        let mut v = self.events.lock().unwrap();
        v.push(e);
        if v.len() > 300 {
            v.remove(0);
        }
    }
}

fn is_partial(p: &Path) -> bool {
    p.extension().map(|e| PARTIAL.contains(&e.to_string_lossy().to_lowercase().as_str())).unwrap_or(false)
}

/// Starts the worker thread. `wake` is called when there is something new for the UI.
pub fn start(shared: Arc<Shared>, wake: impl Fn() + Send + 'static) {
    std::thread::spawn(move || worker(shared, wake));
}

fn worker(sh: Arc<Shared>, wake: impl Fn()) {
    let (tx, rx) = mpsc::channel::<notify::Result<notify::Event>>();
    let mut watcher: Option<RecommendedWatcher> = None;
    let mut gen_seen = 0u64;
    let mut db = engine::load_db();
    let mut db_at = Instant::now();
    // path -> (last time we saw a change, size at last check)
    let mut pending: HashMap<PathBuf, (Instant, u64)> = HashMap::new();
    let mut partial_until = Instant::now();

    while !sh.stop.load(Ordering::Relaxed) {
        // (re)create the watcher when folders/enabled change
        let g = sh.watch_gen.load(Ordering::Relaxed);
        if g != gen_seen {
            gen_seen = g;
            watcher = None;
            pending.clear();
            if sh.enabled.load(Ordering::Relaxed) {
                let txc = tx.clone();
                if let Ok(mut w) = notify::recommended_watcher(move |r| {
                    let _ = txc.send(r);
                }) {
                    let mut n = 0;
                    for f in sh.folders.lock().unwrap().iter() {
                        if w.watch(f, RecursiveMode::Recursive).is_ok() {
                            n += 1;
                        }
                    }
                    sh.push(Event::Info(format!("Real-time protection on ({n} folder(s))")));
                    watcher = Some(w);
                }
            } else {
                sh.push(Event::Info("Real-time protection paused".into()));
            }
            wake();
        }

        match rx.recv_timeout(Duration::from_millis(400)) {
            Ok(Ok(ev)) => {
                if matches!(ev.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    for p in ev.paths {
                        if is_partial(&p) {
                            partial_until = Instant::now() + Duration::from_secs(15);
                        } else if p.is_file() {
                            pending.insert(p, (Instant::now(), u64::MAX));
                        }
                    }
                }
            }
            Ok(Err(_)) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        let _keep = &watcher;

        if db_at.elapsed() > Duration::from_secs(300) {
            db = engine::load_db();
            db_at = Instant::now();
        }

        // download state: partial files recently seen, or files still waiting to settle
        sh.downloading.store(!pending.is_empty() || Instant::now() < partial_until, Ordering::Relaxed);

        // scan files whose size stopped changing for ~1.5 s
        let now = Instant::now();
        let ready: Vec<PathBuf> = pending
            .iter()
            .filter(|(_, (t, _))| now.duration_since(*t) >= Duration::from_millis(1500))
            .map(|(p, _)| p.clone())
            .collect();
        for p in ready {
            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            let (t, last) = pending[&p];
            if size != last {
                pending.insert(p, (t, size)); // changed since last look: check again later
                continue;
            }
            pending.remove(&p);
            if let Some(f) = engine::scan_one(&p, &db) {
                let auto = sh.auto_quarantine.load(Ordering::Relaxed) && f.sev == Sev::Malware;
                sh.push(Event::Found(f.clone()));
                if auto {
                    match engine::quarantine(&f) {
                        Ok(()) => sh.push(Event::Quarantined(f.path.clone())),
                        Err(e) => sh.push(Event::Info(format!("Could not quarantine: {e}"))),
                    }
                }
                wake();
            }
        }
    }
}

/// Folders the user can choose to watch.
pub fn default_folders() -> Vec<(&'static str, PathBuf)> {
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    let home = env("USERPROFILE").or_else(|| env("HOME"));
    let mut v = Vec::new();
    if let Some(h) = &home {
        v.push(("Downloads", h.join("Downloads")));
        v.push(("Desktop", h.join("Desktop")));
    }
    if let Some(t) = env("TEMP") {
        v.push(("Temp", t));
    }
    v
}

/// Current process memory in MB (working set on Windows, RSS on Linux).
pub fn own_mem_mb(sys: &mut sysinfo::System) -> u64 {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate};
    if let Ok(pid) = sysinfo::get_current_pid() {
        sys.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), true, ProcessRefreshKind::nothing().with_memory());
        return sys.process(pid).map(|p| p.memory() / 1048576).unwrap_or(0);
    }
    0
}

/// Gives unused memory back to the OS. Windows: trims the working set. Elsewhere: no-op.
pub fn trim_memory() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        K32EmptyWorkingSet(GetCurrentProcess());
    }
}

// ---------------------------------------------------------------- settings
pub struct Settings {
    pub protect: bool,
    pub auto_quarantine: bool,
    pub folders: Vec<bool>, // same order as default_folders()
    pub autostart: bool,
}

fn settings_path() -> PathBuf {
    engine::data_dir().join("settings.txt")
}

impl Settings {
    pub fn load() -> Self {
        let mut s = Settings { protect: true, auto_quarantine: true, folders: vec![true, false, false], autostart: false };
        if let Ok(t) = fs::read_to_string(settings_path()) {
            for l in t.lines() {
                if let Some((k, v)) = l.split_once('=') {
                    let b = v.trim() == "1";
                    match k.trim() {
                        "protect" => s.protect = b,
                        "auto_quarantine" => s.auto_quarantine = b,
                        "autostart" => s.autostart = b,
                        k if k.starts_with("folder") => {
                            if let Ok(i) = k[6..].parse::<usize>() {
                                if i < s.folders.len() {
                                    s.folders[i] = b;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        s
    }
    pub fn save(&self) {
        let mut t = format!("protect={}\nauto_quarantine={}\nautostart={}\n", self.protect as u8, self.auto_quarantine as u8, self.autostart as u8);
        for (i, b) in self.folders.iter().enumerate() {
            t.push_str(&format!("folder{i}={}\n", *b as u8));
        }
        let _ = fs::create_dir_all(engine::data_dir());
        let _ = fs::write(settings_path(), t);
    }
}

/// Adds/removes the "start with Windows" entry (current user, no admin needed).
pub fn set_autostart(on: bool) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        let mut c = std::process::Command::new("reg");
        if on {
            if let Ok(exe) = std::env::current_exe() {
                c.args(["add", key, "/v", "ThunderScan", "/t", "REG_SZ", "/d", &format!("\"{}\" --tray", exe.display()), "/f"]);
            }
        } else {
            c.args(["delete", key, "/v", "ThunderScan", "/f"]);
        }
        let _ = c.creation_flags(0x0800_0000).status();
    }
    #[cfg(not(windows))]
    let _ = on;
}

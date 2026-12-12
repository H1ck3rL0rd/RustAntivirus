//! The scan engine: collect files, hash them, compare with the known-bad list, apply simple heuristics.

use eframe::egui;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

/// Files bigger than this are not hashed (keeps scans fast).
const HASH_SIZE_CAP: u64 = 256 * 1024 * 1024;

/// Extensions that normally hold documents or media.
const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif",
    "bmp", "mp3", "mp4", "avi", "mkv", "zip", "rar",
];
/// Extensions that run code when opened.
const RUNNABLE_EXTS: &[&str] = &["exe", "scr", "com", "bat", "cmd", "pif", "vbs", "jse", "js", "wsf", "lnk"];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ThreatState {
    Open,
    Quarantined,
    Ignored,
    Failed,
}

#[derive(Clone)]
pub struct Threat {
    pub path: PathBuf,
    pub severity: Severity,
    pub reason: String,
    pub sha256: Option<String>,
    pub state: ThreatState,
    pub error: Option<String>,
}

#[derive(Clone)]
pub enum ScanKind {
    Quick,
    Full,
    Custom(PathBuf),
}

impl ScanKind {
    pub fn label(&self) -> &'static str {
        match self {
            ScanKind::Quick => "Quick scan",
            ScanKind::Full => "Full scan",
            ScanKind::Custom(_) => "Custom scan",
        }
    }
}

pub struct Ctl {
    pub pause: AtomicBool,
    pub stop: AtomicBool,
}

pub enum Msg {
    Listing(u64),
    Total(u64),
    Progress { current: String, scanned: u64 },
    Threat(Threat),
    Done { scanned: u64, stopped: bool, secs: u64 },
}

fn add_hash_lines(set: &mut HashSet<String>, text: &str) {
    set.extend(crate::store::parse_hashes(text));
}

/// Built-in list plus anything in `hashes.txt` in the data folder.
pub fn load_hashes(data_dir: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    add_hash_lines(&mut set, include_str!("../data/known_bad.txt"));
    if let Ok(s) = fs::read_to_string(data_dir.join("hashes.txt")) {
        add_hash_lines(&mut set, &s);
    }
    set
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Returns (sha256 hex, starts with "MZ").
pub fn hash_reader<R: Read>(mut r: R) -> std::io::Result<(String, bool)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut first = true;
    let mut mz = false;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if first {
            mz = n >= 2 && &buf[..2] == b"MZ";
            first = false;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex(&hasher.finalize()), mz))
}

/// Check one file. Returns a threat if something looks wrong.
pub fn analyze(path: &Path, hashes: &HashSet<String>) -> Option<Threat> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();

    let mut found: Option<(Severity, String)> = None;
    let mut sha: Option<String> = None;

    // invoice.pdf.exe
    if RUNNABLE_EXTS.contains(&ext.as_str()) {
        if let Some(stem) = name.strip_suffix(&format!(".{ext}")) {
            let inner = Path::new(stem).extension().map(|e| e.to_string_lossy().to_string());
            if inner.map_or(false, |i| DOC_EXTS.contains(&i.as_str())) {
                found = Some((Severity::Low, "Double file extension".to_string()));
            }
        }
    }

    if meta.len() <= HASH_SIZE_CAP {
        if let Ok(f) = File::open(path) {
            if let Ok((digest, is_mz)) = hash_reader(f) {
                if hashes.contains(&digest) {
                    return Some(Threat {
                        path: path.to_path_buf(),
                        severity: Severity::High,
                        reason: "Known malware hash".to_string(),
                        sha256: Some(digest),
                        state: ThreatState::Open,
                        error: None,
                    });
                }
                // a program pretending to be a document or picture
                if is_mz && DOC_EXTS.contains(&ext.as_str()) {
                    found = Some((Severity::Medium, format!("Program disguised as a .{ext} file")));
                }
                sha = Some(digest);
            }
        }
    }

    found.map(|(severity, reason)| Threat {
        path: path.to_path_buf(),
        severity,
        reason,
        sha256: sha,
        state: ThreatState::Open,
        error: None,
    })
}

pub fn roots_for(kind: &ScanKind) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = match kind {
        ScanKind::Custom(p) => vec![p.clone()],
        ScanKind::Quick => {
            let mut v = Vec::new();
            let home = dirs::home_dir();
            v.extend(dirs::download_dir().or_else(|| home.as_ref().map(|h| h.join("Downloads"))));
            v.extend(dirs::desktop_dir().or_else(|| home.as_ref().map(|h| h.join("Desktop"))));
            v.push(std::env::temp_dir());
            if cfg!(windows) {
                if let Some(a) = dirs::data_dir() {
                    v.push(a.join("Microsoft").join("Windows").join("Start Menu").join("Programs").join("Startup"));
                }
            }
            v
        }
        ScanKind::Full => {
            if cfg!(windows) {
                ('C'..='Z').map(|d| PathBuf::from(format!("{d}:\\"))).collect()
            } else {
                vec![PathBuf::from("/")]
            }
        }
    };
    roots.retain(|p| p.exists());
    let mut seen = HashSet::new();
    roots.retain(|p| seen.insert(p.clone()));
    roots
}

fn skip_dir(p: &Path, quarantine_dir: &Path) -> bool {
    if p.starts_with(quarantine_dir) {
        return true;
    }
    if cfg!(unix) && ["/proc", "/sys", "/dev", "/run", "/snap"].iter().any(|s| p == Path::new(s)) {
        return true;
    }
    p.file_name().map_or(false, |n| {
        let n = n.to_string_lossy();
        n == "System Volume Information" || n == "$Recycle.Bin"
    })
}

pub fn spawn(
    kind: ScanKind,
    hashes: Arc<HashSet<String>>,
    ctl: Arc<Ctl>,
    tx: Sender<Msg>,
    ctx: egui::Context,
    quarantine_dir: PathBuf,
) {
    std::thread::spawn(move || {
        let started = Instant::now();
        let mut paused = Duration::ZERO;
        let send = |m: Msg| {
            let _ = tx.send(m);
            ctx.request_repaint();
        };

        // 1. list files, so we can show a percentage
        let mut files: Vec<PathBuf> = Vec::new();
        'walk: for root in roots_for(&kind) {
            let walker = WalkDir::new(&root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| !skip_dir(e.path(), &quarantine_dir))
                .filter_map(|e| e.ok());
            for entry in walker {
                if ctl.stop.load(Relaxed) {
                    break 'walk;
                }
                if entry.file_type().is_file() {
                    files.push(entry.into_path());
                    if files.len() % 1000 == 0 {
                        send(Msg::Listing(files.len() as u64));
                    }
                }
            }
        }
        send(Msg::Total(files.len() as u64));

        // 2. check every file
        let mut scanned = 0u64;
        let mut last_sent = Instant::now();
        for path in &files {
            while ctl.pause.load(Relaxed) && !ctl.stop.load(Relaxed) {
                let t = Instant::now();
                std::thread::sleep(Duration::from_millis(100));
                paused += t.elapsed();
            }
            if ctl.stop.load(Relaxed) {
                break;
            }
            if let Some(t) = analyze(path, &hashes) {
                send(Msg::Threat(t));
            }
            scanned += 1;
            if scanned % 20 == 0 || last_sent.elapsed() > Duration::from_millis(100) {
                send(Msg::Progress { current: path.display().to_string(), scanned });
                last_sent = Instant::now();
            }
        }
        send(Msg::Done {
            scanned,
            stopped: ctl.stop.load(Relaxed),
            secs: started.elapsed().saturating_sub(paused).as_secs(),
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    // The standard EICAR antivirus test string. It is harmless and only hashed in memory here.
    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vigil_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn eicar_hash_is_in_builtin_list() {
        let (digest, _) = hash_reader(EICAR).unwrap();
        let hashes = load_hashes(Path::new("/nonexistent"));
        assert!(hashes.contains(&digest));
    }

    #[test]
    fn known_hash_is_high_severity() {
        let d = temp_dir("hash");
        let f = d.join("sample.bin");
        fs::write(&f, b"pretend this is malware").unwrap();
        let (digest, _) = hash_reader(&b"pretend this is malware"[..]).unwrap();
        let hashes: HashSet<String> = [digest].into_iter().collect();
        let t = analyze(&f, &hashes).expect("should be flagged");
        assert_eq!(t.severity, Severity::High);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn disguised_program_is_medium() {
        let d = temp_dir("mz");
        let f = d.join("holiday.pdf");
        fs::write(&f, b"MZ\x90\x00 fake header").unwrap();
        let t = analyze(&f, &HashSet::new()).expect("should be flagged");
        assert_eq!(t.severity, Severity::Medium);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn double_extension_is_low() {
        let d = temp_dir("dbl");
        let f = d.join("invoice.pdf.exe");
        fs::write(&f, b"just text").unwrap();
        let t = analyze(&f, &HashSet::new()).expect("should be flagged");
        assert_eq!(t.severity, Severity::Low);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn normal_files_are_clean() {
        let d = temp_dir("ok");
        let a = d.join("notes.txt");
        let b = d.join("setup.exe");
        fs::write(&a, b"hello").unwrap();
        fs::write(&b, b"MZ\x90\x00 a normal program").unwrap();
        assert!(analyze(&a, &HashSet::new()).is_none());
        assert!(analyze(&b, &HashSet::new()).is_none());
        let _ = fs::remove_dir_all(&d);
    }
}

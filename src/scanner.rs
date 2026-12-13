//! The scan engine: collect files, hash them, compare with the known-bad list, apply simple heuristics.

use eframe::egui;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use walkdir::WalkDir;

use crate::yara::{YaraEngine, YARA_SIZE_CAP};

/// Files bigger than this are not hashed (keeps scans fast).
const HASH_SIZE_CAP: u64 = 256 * 1024 * 1024;

/// Extensions that normally hold documents or media.
pub const DOC_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif",
    "bmp", "mp3", "mp4", "avi", "mkv", "zip", "rar",
];
/// Windows program files that get the packed/encrypted (high entropy) check.
const PE_EXTS: &[&str] = &["exe", "dll", "sys", "scr", "ocx", "cpl", "drv"];
/// Shannon entropy (bits per byte, 0..=8) above which a program looks packed, encrypted or obfuscated.
pub const ENTROPY_THRESHOLD: f64 = 7.2;
/// Tiny files cannot be judged by entropy.
const MIN_ENTROPY_SIZE: u64 = 8 * 1024;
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
    /// Full scans do not count first: files are checked while the disk is still being walked.
    Streaming,
    Done { scanned: u64, stopped: bool, secs: u64, skipped: u64 },
}

fn add_hash_lines(set: &mut HashSet<String>, text: &str) {
    set.extend(crate::store::parse_hashes(text));
}

/// Built-in list plus anything in `hashes.txt` in the data folder.
pub fn load_hashes(data_dir: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    add_hash_lines(&mut set, include_str!("../data/known_bad.txt"));
    if let Ok(bytes) = fs::read(data_dir.join("hashes.txt")) {
        add_hash_lines(&mut set, &crate::store::decode_text(&bytes));
    }
    // hashes Vigil learned from VirusTotal
    if let Ok(bytes) = fs::read(data_dir.join("learned.txt")) {
        add_hash_lines(&mut set, &crate::store::decode_text(&bytes));
    }
    set
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What one pass over a file's bytes tells us.
pub struct HashInfo {
    pub digest: String,
    /// Starts with "MZ".
    pub is_mz: bool,
    /// Valid "MZ" header whose e_lfanew points to a "PE\0\0" signature.
    pub is_pe: bool,
    /// Shannon entropy in bits per byte (0.0 when not requested).
    pub entropy: f64,
    /// The file carries an installer framework marker (Inno Setup, NSIS, WiX). Only looked for with `want_entropy`.
    pub installer: bool,
    /// The PE file has a digital-signature block. Only its presence is checked, not whether it is valid.
    pub has_signature_block: bool,
}

/// Byte strings that installer frameworks leave in the first part of their .exe stub.
const INSTALLER_MARKERS: &[&[u8]] = &[b"InnoSetupLdrWindow", b"Inno Setup Setup Data", b"Nullsoft Install System", b".wixburn", b"WixBundleManifest"];
/// How much of the start of a file is searched for installer markers.
const MARKER_WINDOW: usize = 1024 * 1024;

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn has_installer_marker(prefix: &[u8]) -> bool {
    INSTALLER_MARKERS.iter().any(|m| contains_bytes(prefix, m))
}

/// True when the PE optional header lists a certificate table (data directory 4) with a non-zero size.
fn has_signature_block(head: &[u8]) -> bool {
    if !has_pe_signature(head) {
        return false;
    }
    let off = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
    let opt = off + 24;
    if opt + 2 > head.len() {
        return false;
    }
    let dirs = match u16::from_le_bytes([head[opt], head[opt + 1]]) {
        0x10b => opt + 96,
        0x20b => opt + 112,
        _ => return false,
    };
    let entry = dirs + 4 * 8;
    if entry + 8 > head.len() {
        return false;
    }
    let size = u32::from_le_bytes([head[entry + 4], head[entry + 5], head[entry + 6], head[entry + 7]]);
    size > 0
}

/// Shannon entropy from a byte histogram: H = -sum(p * log2(p)), 0.0 (constant) to 8.0 (uniformly random).
pub fn shannon_entropy(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let t = total as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / t;
            -p * p.log2()
        })
        .sum()
}

fn has_pe_signature(head: &[u8]) -> bool {
    if head.len() < 0x40 || &head[..2] != b"MZ" {
        return false;
    }
    let off = u32::from_le_bytes([head[0x3c], head[0x3d], head[0x3e], head[0x3f]]) as usize;
    match off.checked_add(4) {
        Some(end) if end <= head.len() => &head[off..end] == b"PE\0\0",
        _ => false,
    }
}

/// Hash a stream in one pass. With `want_entropy` it also builds a byte histogram for the entropy value.
pub fn hash_reader<R: Read>(mut r: R, want_entropy: bool) -> std::io::Result<HashInfo> {
    const HEAD: usize = 4096;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut head: Vec<u8> = Vec::with_capacity(HEAD);
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    let mut prefix: Vec<u8> = Vec::new();
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if head.len() < HEAD {
            let take = (HEAD - head.len()).min(n);
            head.extend_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
        if want_entropy {
            if prefix.len() < MARKER_WINDOW {
                let take = (MARKER_WINDOW - prefix.len()).min(n);
                prefix.extend_from_slice(&buf[..take]);
            }
            for &b in &buf[..n] {
                counts[b as usize] += 1;
            }
            total += n as u64;
        }
    }
    Ok(HashInfo {
        digest: hex(&hasher.finalize()),
        is_mz: head.len() >= 2 && &head[..2] == b"MZ",
        is_pe: has_pe_signature(&head),
        entropy: if want_entropy { shannon_entropy(&counts, total) } else { 0.0 },
        installer: want_entropy && has_installer_marker(&prefix),
        has_signature_block: want_entropy && has_signature_block(&head),
    })
}

/// Check one file. Returns a threat if something looks wrong.
/// Files that could not be checked in the current scan (locked, no permission, or too large to hash).
#[cfg(test)]
static FORCE_STREAMING: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
fn force_streaming() -> bool {
    FORCE_STREAMING.load(Relaxed)
}
#[cfg(not(test))]
fn force_streaming() -> bool {
    false
}

static SKIPPED: AtomicU64 = AtomicU64::new(0);

fn note_skipped(count: bool) {
    if count {
        SKIPPED.fetch_add(1, Relaxed);
    }
}

/// Check one file during a scan (unreadable files are counted as skipped).
pub fn analyze(path: &Path, hashes: &HashSet<String>, yara: &YaraEngine) -> Option<Threat> {
    analyze_inner(path, hashes, yara, true)
}

/// Check one file for live protection (does not touch the scan's skipped counter).
pub fn analyze_live(path: &Path, hashes: &HashSet<String>, yara: &YaraEngine) -> Option<Threat> {
    analyze_inner(path, hashes, yara, false)
}

fn analyze_inner(path: &Path, hashes: &HashSet<String>, yara: &YaraEngine, count_skips: bool) -> Option<Threat> {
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

    if meta.len() > HASH_SIZE_CAP {
        note_skipped(count_skips);
    } else {
        let mut readable = false;
        if let Ok(f) = File::open(path) {
            let check_entropy = PE_EXTS.contains(&ext.as_str()) && meta.len() >= MIN_ENTROPY_SIZE;
            if let Ok(HashInfo { digest, is_mz, is_pe, entropy, installer, has_signature_block }) = hash_reader(f, check_entropy) {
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
                // packed / encrypted / obfuscated program: very uniform byte distribution
                // (installers are compressed on purpose, so they are not judged by entropy;
                // a signature block lowers the severity, but is not verified)
                if check_entropy && is_pe && !installer && entropy > ENTROPY_THRESHOLD {
                    let candidate = if has_signature_block {
                        (Severity::Low, format!("High entropy; has a signature block that Vigil does not verify (entropy {entropy:.2})"))
                    } else {
                        (Severity::Medium, format!("High Entropy / Packed (entropy {entropy:.2})"))
                    };
                    if found.as_ref().map_or(true, |(sev, _)| *sev < candidate.0) {
                        found = Some(candidate);
                    }
                }
                sha = Some(digest);
                readable = true;
            }
        }
        if !readable {
            note_skipped(count_skips);
        }
    }

    // archives: look inside .zip files
    if ext == "zip" && meta.len() <= crate::archive::MAX_ARCHIVE_BYTES {
        if let Some(hit) = crate::archive::scan_zip(path, hashes) {
            if hit.severity == Severity::High {
                return Some(Threat {
                    path: path.to_path_buf(),
                    severity: Severity::High,
                    reason: hit.reason,
                    sha256: hit.sha256,
                    state: ThreatState::Open,
                    error: None,
                });
            }
            if found.as_ref().map_or(true, |(sev, _)| *sev < hit.severity) {
                found = Some((hit.severity, hit.reason));
            }
        }
    }

    // layer 3: YARA rules (a match is always High and wins over the heuristics)
    if !yara.is_empty() && meta.len() <= YARA_SIZE_CAP {
        if let Some(hit) = yara.scan_file_hit(path) {
            // community rules are broad and sometimes fire on legitimate tools: Medium; our own rules: High
            let (severity, label) = if hit.community { (Severity::Medium, "YARA (community)") } else { (Severity::High, "YARA") };
            if severity == Severity::High || found.as_ref().map_or(true, |(sev, _)| *sev < severity) {
                return Some(Threat {
                    path: path.to_path_buf(),
                    severity,
                    reason: format!("{label}: {}", hit.names.join(", ")),
                    sha256: sha,
                    state: ThreatState::Open,
                    error: None,
                });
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
            v.extend(dirs::document_dir().or_else(|| home.as_ref().map(|h| h.join("Documents"))));
            v.push(std::env::temp_dir());
            // programs started automatically (Run keys, scheduled tasks)
            v.extend(crate::startup::persistence_paths());
            if cfg!(windows) {
                // programs that hide in AppData\Roaming and \Local\Programs
                if let Some(l) = dirs::data_local_dir() {
                    v.push(l.join("Programs"));
                }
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
    yara: Arc<YaraEngine>,
    ctl: Arc<Ctl>,
    tx: Sender<Msg>,
    ctx: egui::Context,
    quarantine_dir: PathBuf,
) {
    std::thread::spawn(move || {
        let started = Instant::now();
        let send = |m: Msg| {
            let _ = tx.send(m);
            ctx.request_repaint();
        };

        // 1. list files first so we can show a percentage (not for a full scan: it starts checking at once)
        let streaming = matches!(kind, ScanKind::Full) || cfg!(test) && force_streaming();
        let mut files: Vec<PathBuf> = Vec::new();
        if streaming {
            send(Msg::Streaming);
        } else {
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
        }

        // 2. check every file, in parallel on all cores
        SKIPPED.store(0, Relaxed);
        let scanned = AtomicU64::new(0);
        let last_sent = Mutex::new(Instant::now());

        // pause clock: counts the time spent paused so it can be left out of the elapsed time
        let finished = Arc::new(AtomicBool::new(false));
        let paused_ms = Arc::new(AtomicU64::new(0));
        let clock = {
            let (ctl, finished, paused_ms) = (ctl.clone(), finished.clone(), paused_ms.clone());
            std::thread::spawn(move || {
                let mut last = Instant::now();
                while !finished.load(Relaxed) {
                    std::thread::sleep(Duration::from_millis(25));
                    let dt = last.elapsed();
                    last = Instant::now();
                    if ctl.pause.load(Relaxed) && !ctl.stop.load(Relaxed) {
                        paused_ms.fetch_add(dt.as_millis() as u64, Relaxed);
                    }
                }
            })
        };

        let check = |tx: &mut Sender<Msg>, path: &Path| {
            while ctl.pause.load(Relaxed) && !ctl.stop.load(Relaxed) {
                std::thread::sleep(Duration::from_millis(50));
            }
            if ctl.stop.load(Relaxed) {
                return;
            }
            if let Some(t) = analyze(path, &hashes, &yara) {
                let _ = tx.send(Msg::Threat(t));
                ctx.request_repaint();
            }
            let n = scanned.fetch_add(1, Relaxed) + 1;
            if n % 50 == 0 {
                // only one worker reports at a time, and the count is read inside the lock so it never goes backwards
                if let Ok(mut last) = last_sent.try_lock() {
                    if last.elapsed() > Duration::from_millis(100) {
                        *last = Instant::now();
                        let _ = tx.send(Msg::Progress { current: path.display().to_string(), scanned: scanned.load(Relaxed) });
                        ctx.request_repaint();
                    }
                }
            }
        };
        let work = || {
            if streaming {
                // walk the disk and hand files to the worker threads as they are found
                let walkers = roots_for(&kind).into_iter().flat_map(|root| {
                    WalkDir::new(root)
                        .follow_links(false)
                        .into_iter()
                        .filter_entry(|e| !skip_dir(e.path(), &quarantine_dir))
                        .filter_map(|e| e.ok())
                        .filter(|e| e.file_type().is_file())
                });
                walkers
                    .take_while(|_| !ctl.stop.load(Relaxed))
                    .par_bridge()
                    .for_each_with(tx.clone(), |tx, e| check(tx, e.path()));
            } else {
                files.par_iter().for_each_with(tx.clone(), |tx, path| check(tx, path));
            }
        };
        // leave a little room for the UI: all cores, but at least 2 and at most 16 threads
        let threads = std::thread::available_parallelism().map_or(2, |n| n.get()).clamp(2, 16);
        match rayon::ThreadPoolBuilder::new().num_threads(threads).thread_name(|i| format!("vigil-scan-{i}")).build() {
            Ok(pool) => pool.install(work),
            Err(_) => work(),
        }
        finished.store(true, Relaxed);
        let _ = clock.join();

        let scanned = scanned.load(Relaxed);
        send(Msg::Done {
            scanned,
            stopped: ctl.stop.load(Relaxed),
            secs: started.elapsed().saturating_sub(Duration::from_millis(paused_ms.load(Relaxed))).as_secs(),
            skipped: SKIPPED.load(Relaxed),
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
        let digest = hash_reader(EICAR, false).unwrap().digest;
        let hashes = load_hashes(Path::new("/nonexistent"));
        assert!(hashes.contains(&digest));
    }

    #[test]
    fn known_hash_is_high_severity() {
        let d = temp_dir("hash");
        let f = d.join("sample.bin");
        fs::write(&f, b"pretend this is malware").unwrap();
        let digest = hash_reader(&b"pretend this is malware"[..], false).unwrap().digest;
        let hashes: HashSet<String> = [digest].into_iter().collect();
        let t = analyze(&f, &hashes, &YaraEngine::empty()).expect("should be flagged");
        assert_eq!(t.severity, Severity::High);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn disguised_program_is_medium() {
        let d = temp_dir("mz");
        let f = d.join("holiday.pdf");
        fs::write(&f, b"MZ\x90\x00 fake header").unwrap();
        let t = analyze(&f, &HashSet::new(), &YaraEngine::empty()).expect("should be flagged");
        assert_eq!(t.severity, Severity::Medium);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn double_extension_is_low() {
        let d = temp_dir("dbl");
        let f = d.join("invoice.pdf.exe");
        fs::write(&f, b"just text").unwrap();
        let t = analyze(&f, &HashSet::new(), &YaraEngine::empty()).expect("should be flagged");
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
        assert!(analyze(&a, &HashSet::new(), &YaraEngine::empty()).is_none());
        assert!(analyze(&b, &HashSet::new(), &YaraEngine::empty()).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    /// Deterministic pseudo-random bytes (xorshift), i.e. data with an entropy close to 8.0.
    fn noise(len: usize) -> Vec<u8> {
        let mut x = 0x9E3779B97F4A7C15u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    /// A minimal "PE": MZ header, e_lfanew = 0x80, "PE\0\0" signature, then the given body.
    fn fake_pe(body: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; 0x80];
        v[0] = b'M';
        v[1] = b'Z';
        v[0x3c] = 0x80;
        v.extend_from_slice(b"PE\0\0");
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn entropy_of_known_inputs() {
        let mut zeros = [0u64; 256];
        zeros[0] = 1000;
        assert_eq!(shannon_entropy(&zeros, 1000), 0.0);
        let uniform = [10u64; 256];
        assert!((shannon_entropy(&uniform, 2560) - 8.0).abs() < 1e-9);
        let mut two = [0u64; 256];
        two[1] = 50;
        two[2] = 50;
        assert!((shannon_entropy(&two, 100) - 1.0).abs() < 1e-9);
        assert_eq!(shannon_entropy(&zeros, 0), 0.0);
    }

    #[test]
    fn hash_reader_reports_pe_and_entropy() {
        let data = fake_pe(&noise(32 * 1024));
        let info = hash_reader(&data[..], true).unwrap();
        assert!(info.is_mz && info.is_pe);
        assert!(info.entropy > ENTROPY_THRESHOLD, "entropy was {}", info.entropy);
        let plain = hash_reader(&b"MZ plain"[..], true).unwrap();
        assert!(plain.is_mz && !plain.is_pe);
        assert_eq!(hash_reader(&data[..], false).unwrap().entropy, 0.0);
    }

    #[test]
    fn packed_exe_is_medium() {
        let d = temp_dir("packed");
        let f = d.join("packed.exe");
        fs::write(&f, fake_pe(&noise(64 * 1024))).unwrap();
        let t = analyze(&f, &HashSet::new(), &YaraEngine::empty()).expect("high entropy exe should be flagged");
        assert_eq!(t.severity, Severity::Medium);
        assert!(t.reason.starts_with("High Entropy / Packed"), "reason was {}", t.reason);
        let dll = d.join("packed.dll");
        fs::write(&dll, fake_pe(&noise(64 * 1024))).unwrap();
        assert!(analyze(&dll, &HashSet::new(), &YaraEngine::empty()).is_some());
        let _ = fs::remove_dir_all(&d);
    }

    /// Fake PE (like `fake_pe`) with a PE32+ optional header whose certificate table entry is set.
    fn fake_signed_pe(body: &[u8]) -> Vec<u8> {
        let mut v = fake_pe(&[]);
        let off = u32::from_le_bytes([v[0x3c], v[0x3d], v[0x3e], v[0x3f]]) as usize;
        let opt = off + 24;
        let entry = opt + 112 + 4 * 8;
        if v.len() < entry + 8 {
            v.resize(entry + 8, 0);
        }
        v[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        v[entry + 4..entry + 8].copy_from_slice(&0x1000u32.to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn installer_with_high_entropy_is_not_flagged() {
        let d = temp_dir("installer");
        let mut data = fake_pe(b"junk InnoSetupLdrWindow more junk");
        data.extend_from_slice(&noise(64 * 1024));
        let f = d.join("MyApp_Setup.exe");
        fs::write(&f, &data).unwrap();
        assert!(hash_reader(&data[..], true).unwrap().installer);
        assert!(analyze(&f, &HashSet::new(), &YaraEngine::empty()).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn signature_block_lowers_entropy_severity_to_low() {
        let d = temp_dir("signed");
        let data = fake_signed_pe(&noise(64 * 1024));
        assert!(hash_reader(&data[..], true).unwrap().has_signature_block);
        let f = d.join("signed.exe");
        fs::write(&f, &data).unwrap();
        let t = analyze(&f, &HashSet::new(), &YaraEngine::empty()).expect("still reported, but quietly");
        assert_eq!(t.severity, Severity::Low);
        assert!(!hash_reader(&fake_pe(&noise(1024))[..], true).unwrap().has_signature_block);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn zip_with_known_bad_file_is_flagged_by_analyze() {
        use std::io::Write;
        let d = temp_dir("zipscan");
        let bad = b"known bad payload inside a zip";
        let mut hs = HashSet::new();
        hs.insert(hash_reader(&bad[..], false).unwrap().digest);
        let z = d.join("download.zip");
        let mut w = zip::ZipWriter::new(File::create(&z).unwrap());
        w.start_file("invoice.exe", zip::write::SimpleFileOptions::default()).unwrap();
        w.write_all(bad).unwrap();
        w.finish().unwrap();
        let t = analyze(&z, &hs, &YaraEngine::empty()).expect("zip must be flagged");
        assert_eq!(t.severity, Severity::High);
        assert!(t.reason.contains("inside archive"), "{}", t.reason);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn community_rule_is_medium_own_rule_is_high() {
        let d = temp_dir("community");
        let own = d.join("own");
        let com = d.join("rules").join("community");
        fs::create_dir_all(&own).unwrap();
        fs::create_dir_all(&com).unwrap();
        fs::write(own.join("o.yar"), r#"rule Own_Rule { strings: $a = "OWN-MARKER-1" condition: $a }"#).unwrap();
        fs::write(com.join("c.yar"), r#"rule Community_Rule { strings: $a = "COMMUNITY-MARKER-2" condition: $a }"#).unwrap();
        let engine = YaraEngine::load(&[own, d.join("rules")]);
        let a = d.join("a.dat");
        fs::write(&a, b"xx OWN-MARKER-1 xx").unwrap();
        let b = d.join("b.dat");
        fs::write(&b, b"xx COMMUNITY-MARKER-2 xx").unwrap();
        let ta = analyze(&a, &HashSet::new(), &engine).unwrap();
        let tb = analyze(&b, &HashSet::new(), &engine).unwrap();
        assert_eq!(ta.severity, Severity::High);
        assert_eq!(ta.reason, "YARA: Own_Rule");
        assert_eq!(tb.severity, Severity::Medium);
        assert_eq!(tb.reason, "YARA (community): Community_Rule");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn low_entropy_or_non_program_is_not_flagged_for_entropy() {
        let d = temp_dir("entropy_ok");
        // normal program: structured, repetitive data
        let calm = d.join("calm.exe");
        let body: Vec<u8> = (0..64 * 1024).map(|i| (i % 32) as u8).collect();
        fs::write(&calm, fake_pe(&body)).unwrap();
        assert!(analyze(&calm, &HashSet::new(), &YaraEngine::empty()).is_none());
        // random data that is not a program (zip/archive/media look like this)
        let blob = d.join("archive.bin");
        fs::write(&blob, noise(64 * 1024)).unwrap();
        assert!(analyze(&blob, &HashSet::new(), &YaraEngine::empty()).is_none());
        // random data with an .exe name but no MZ/PE header
        let fake = d.join("noise.exe");
        fs::write(&fake, noise(64 * 1024)).unwrap();
        assert!(analyze(&fake, &HashSet::new(), &YaraEngine::empty()).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn parallel_scan_finds_every_threat() {
        use std::sync::mpsc::channel;
        let d = temp_dir("par");
        let mut hashes = HashSet::new();
        for i in 0..200 {
            let body = format!("file number {i}");
            fs::write(d.join(format!("f{i}.dat")), &body).unwrap();
            if i % 20 == 0 {
                hashes.insert(hash_reader(body.as_bytes(), false).unwrap().digest);
            }
        }
        let (tx, rx) = channel();
        let ctl = Arc::new(Ctl { pause: Default::default(), stop: Default::default() });
        spawn(ScanKind::Custom(d.clone()), Arc::new(hashes), Arc::new(YaraEngine::empty()), ctl, tx, egui::Context::default(), d.join("q"));
        let mut threats = 0;
        let mut scanned = 0;
        while let Ok(m) = rx.recv_timeout(Duration::from_secs(30)) {
            match m {
                Msg::Threat(_) => threats += 1,
                Msg::Done { scanned: n, stopped, .. } => {
                    assert!(!stopped);
                    scanned = n;
                    break;
                }
                _ => {}
            }
        }
        assert_eq!(scanned, 200);
        assert_eq!(threats, 10);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn streaming_scan_finds_every_threat() {
        use std::sync::mpsc::channel;
        let d = temp_dir("stream");
        let mut hashes = HashSet::new();
        for i in 0..200 {
            let body = format!("file number {i}");
            fs::write(d.join(format!("f{i}.dat")), &body).unwrap();
            if i % 20 == 0 {
                hashes.insert(hash_reader(body.as_bytes(), false).unwrap().digest);
            }
        }
        FORCE_STREAMING.store(true, Relaxed);
        let (tx, rx) = channel();
        let ctl = Arc::new(Ctl { pause: Default::default(), stop: Default::default() });
        spawn(ScanKind::Custom(d.clone()), Arc::new(hashes), Arc::new(YaraEngine::empty()), ctl, tx, egui::Context::default(), d.join("q"));
        let mut saw_streaming = false;
        let mut threats = 0;
        let mut scanned = 0;
        while let Ok(m) = rx.recv_timeout(Duration::from_secs(30)) {
            match m {
                Msg::Threat(_) => threats += 1,
                Msg::Done { scanned: n, stopped, .. } => {
                    assert!(!stopped);
                    scanned = n;
                    break;
                }
                Msg::Streaming => saw_streaming = true,
                _ => {}
            }
        }
        FORCE_STREAMING.store(false, Relaxed);
        assert!(saw_streaming);
        assert_eq!(scanned, 200);
        assert_eq!(threats, 10);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn yara_match_is_high_and_named() {
        let d = temp_dir("yara");
        let rules = d.join("rules");
        fs::create_dir_all(&rules).unwrap();
        fs::write(rules.join("t.yar"), r#"rule Evil_Family_X { strings: $a = "EVIL-MARKER-123" condition: $a }"#).unwrap();
        let engine = YaraEngine::load(&[rules]);
        let bad = d.join("sample.dat");
        fs::write(&bad, b"header EVIL-MARKER-123 trailer").unwrap();
        let ok = d.join("fine.dat");
        fs::write(&ok, b"harmless").unwrap();
        let t = analyze(&bad, &HashSet::new(), &engine).expect("YARA should flag it");
        assert_eq!(t.severity, Severity::High);
        assert_eq!(t.reason, "YARA: Evil_Family_X");
        assert!(analyze(&ok, &HashSet::new(), &engine).is_none());
        let _ = fs::remove_dir_all(&d);
    }
}

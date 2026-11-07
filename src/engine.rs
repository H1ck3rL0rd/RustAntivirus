//! Scan engine: parallel directory walk, SHA-256 signatures, EICAR, heuristics, quarantine.
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

/// SHA-256 of the standard EICAR anti-virus test file.
pub const EICAR_SHA: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const EICAR_TXT: &[u8] = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!";
const MAX_SIZE: u64 = 200 * 1024 * 1024;
const HEAD: usize = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Sev {
    Low,
    High,
    Malware,
}

impl Sev {
    pub fn label(self) -> &'static str {
        match self {
            Sev::Malware => "MALWARE",
            Sev::High => "Suspicious",
            Sev::Low => "Check",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub path: PathBuf,
    pub sev: Sev,
    pub reason: String,
    pub sha: String,
}

#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub hashed: AtomicU64,
    pub bytes: AtomicU64,
    pub found: AtomicU64,
    pub done: AtomicBool,
    pub cancel: AtomicBool,
}

pub type Db = HashMap<String, String>;

// ---------------------------------------------------------------- data dir / signatures
pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("ThunderScan")
}

pub fn quarantine_dir() -> PathBuf {
    data_dir().join("Quarantine")
}

/// Loads signatures: built-in EICAR + hashes.txt (next to the exe and in the data dir).
/// Line format: `sha256` or `sha256,Name` or `sha256 Name`; `#` starts a comment.
pub fn load_db() -> Db {
    let mut db = Db::new();
    db.insert(EICAR_SHA.into(), "EICAR-Test-File".into());
    let mut files = vec![data_dir().join("hashes.txt")];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            files.push(d.join("hashes.txt"));
        }
    }
    for f in files {
        if let Ok(t) = fs::read_to_string(f) {
            for line in t.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let mut it = line.splitn(2, |c: char| c == ',' || c.is_whitespace());
                let h = it.next().unwrap_or("").to_lowercase();
                if h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()) {
                    let name = it.next().unwrap_or("Known-Malware").trim().to_string();
                    db.insert(h, if name.is_empty() { "Known-Malware".into() } else { name });
                }
            }
        }
    }
    db
}

// ---------------------------------------------------------------- scan roots
pub fn quick_roots() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from);
    if let Some(t) = env("TEMP") {
        v.push(t);
    }
    if let Some(l) = env("LOCALAPPDATA") {
        v.push(l.join("Temp"));
    }
    if let Some(u) = env("USERPROFILE").or_else(|| env("HOME")) {
        v.push(u.join("Downloads"));
        v.push(u.join("Desktop"));
    }
    if let Some(a) = env("APPDATA") {
        v.push(a); // includes the Startup folder
    }
    if let Some(p) = env("PROGRAMDATA") {
        v.push(p);
    }
    v.push(PathBuf::from(r"C:\Users\Public"));
    #[cfg(not(windows))]
    v.push(PathBuf::from("/tmp"));
    v.sort();
    v.dedup();
    v.retain(|p| p.exists());
    v
}

pub fn drives() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        (b'A'..=b'Z')
            .map(|c| PathBuf::from(format!("{}:\\", c as char)))
            .filter(|p| p.exists())
            .collect()
    }
    #[cfg(not(windows))]
    {
        vec![PathBuf::from("/")]
    }
}

// ---------------------------------------------------------------- heuristics
const EXEC_EXT: &[&str] = &[
    "exe", "dll", "scr", "sys", "com", "pif", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
    "lnk", "jar", "msi", "msp", "cpl", "docm", "xlsm", "pptm", "xlam",
];
const SCRIPT_EXT: &[&str] = &["ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta"];
const DOC_EXT: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "mp3", "mp4", "avi", "zip", "rar",
];
const RUN_EXT: &[&str] = &["exe", "scr", "com", "pif", "bat", "cmd", "vbs", "js", "jar", "msi"];
const BAD_TOKENS: &[&str] = &[
    "-encodedcommand",
    "-enc ",
    "frombase64string",
    "downloadstring",
    "downloadfile",
    "invoke-expression",
    "iex(",
    "iex ",
    "certutil -urlcache",
    "certutil.exe -urlcache",
    "bitsadmin /transfer",
    "-windowstyle hidden",
    "-w hidden",
    "mshta http",
    "regsvr32 /s /n /u /i:http",
    "wscript.shell",
    "invoke-webrequest",
];

fn ext_of(name: &str) -> String {
    name.rsplit('.').next().filter(|e| *e != name).unwrap_or("").to_lowercase()
}

fn double_ext(name: &str) -> bool {
    let n = name.to_lowercase();
    let parts: Vec<&str> = n.split('.').collect();
    parts.len() >= 3 && DOC_EXT.contains(&parts[parts.len() - 2]) && RUN_EXT.contains(&parts[parts.len() - 1])
}

fn entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut c = [0u32; 256];
    for &x in b {
        c[x as usize] += 1;
    }
    let n = b.len() as f64;
    c.iter().filter(|&&k| k > 0).map(|&k| {
        let p = k as f64 / n;
        -p * p.log2()
    }).sum()
}

fn to_text(b: &[u8]) -> String {
    // UTF-16LE (PowerShell -enc style files) or plain text
    if b.len() > 4 && b[1] == 0 && b[3] == 0 {
        let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u).to_lowercase()
    } else {
        String::from_utf8_lossy(b).to_lowercase()
    }
}

fn is_system_path(lower: &str) -> bool {
    lower.contains("\\windows\\") || lower.contains("\\program files") || lower.starts_with("/usr/") || lower.starts_with("/lib")
}

fn risky_dir(lower: &str) -> bool {
    lower.contains("\\temp\\") || lower.contains("\\appdata\\roaming\\") || lower.contains("\\users\\public\\")
        || lower.contains("\\programdata\\") || lower.starts_with("/tmp/") || lower.contains("\\downloads\\")
}

fn is_pe(h: &[u8]) -> bool {
    h.len() > 64 && h[0] == b'M' && h[1] == b'Z'
}

/// Scans one file. Returns (Finding, hashed_bytes).
fn scan_file(path: &Path, size: u64, db: &Db, prog: &Progress) -> Option<Finding> {
    let name = path.file_name()?.to_string_lossy().to_string();
    let ext = ext_of(&name);
    let mut f = File::open(path).ok()?;
    let mut first = vec![0u8; 4096.min(size as usize)];
    let n = f.read(&mut first).ok()?;
    first.truncate(n);

    // EICAR test files are tiny and can have any extension
    let tiny_eicar = (60..=140).contains(&size) && first.windows(EICAR_TXT.len()).any(|w| w == EICAR_TXT);
    let pe = is_pe(&first);
    let interesting = pe || EXEC_EXT.contains(&ext.as_str()) || tiny_eicar;
    if !interesting {
        return None;
    }

    // stream the rest: hash everything, keep the first 1 MB for heuristics
    let mut hasher = Sha256::new();
    hasher.update(&first);
    let mut head = first.clone();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        if prog.cancel.load(Ordering::Relaxed) {
            return None;
        }
        let k = f.read(&mut buf).unwrap_or(0);
        if k == 0 {
            break;
        }
        hasher.update(&buf[..k]);
        if head.len() < HEAD {
            let take = (HEAD - head.len()).min(k);
            head.extend_from_slice(&buf[..take]);
        }
    }
    prog.hashed.fetch_add(1, Ordering::Relaxed);
    prog.bytes.fetch_add(size, Ordering::Relaxed);
    let sha: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();

    if let Some(sig) = db.get(&sha) {
        return Some(Finding { path: path.into(), sev: Sev::Malware, reason: format!("Signature match: {sig}"), sha });
    }
    if tiny_eicar {
        return Some(Finding { path: path.into(), sev: Sev::Malware, reason: "EICAR test string".into(), sha });
    }

    let lower = path.to_string_lossy().to_lowercase();
    let mut score = 0;
    let mut why: Vec<String> = Vec::new();
    if double_ext(&name) {
        score += 4;
        why.push("double extension (document name, program file)".into());
    }
    if pe && DOC_EXT.contains(&ext.as_str()) {
        score += 4;
        why.push(format!("program disguised as .{ext}"));
    }
    if !is_system_path(&lower) {
        if pe && risky_dir(&lower) {
            score += 1;
            why.push("program in a user-writable folder".into());
        }
        if pe && size > 20_000 && entropy(&head) > 7.4 {
            score += 1;
            why.push("packed/encrypted content (high entropy)".into());
        }
        if SCRIPT_EXT.contains(&ext.as_str()) {
            let t = to_text(&head);
            let hits: Vec<&str> = BAD_TOKENS.iter().copied().filter(|k| t.contains(k)).collect();
            if !hits.is_empty() {
                score += 2 * hits.len().min(3) as i32;
                if risky_dir(&lower) {
                    score += 1;
                }
                why.push(format!("script uses: {}", hits.iter().take(3).cloned().collect::<Vec<_>>().join(", ")));
            }
        }
    }
    let sev = if score >= 4 { Sev::High } else if score >= 2 { Sev::Low } else { return None };
    Some(Finding { path: path.into(), sev, reason: why.join("; "), sha })
}

/// Scans one file (used by real-time protection). Sequential, small buffers.
pub fn scan_one(path: &Path, db: &Db) -> Option<Finding> {
    let size = fs::metadata(path).ok()?.len();
    if !(1..=MAX_SIZE).contains(&size) {
        return None;
    }
    scan_file(path, size, db, &Progress::default())
}

pub fn scan(roots: Vec<PathBuf>, db: Arc<Db>, prog: Arc<Progress>, out: Arc<Mutex<Vec<Finding>>>) {
    let skip = quarantine_dir();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
    pool.install(|| {
        for root in roots {
            if prog.cancel.load(Ordering::Relaxed) {
                break;
            }
            let walker = WalkDir::new(&root).follow_links(false).into_iter().filter_entry(|e| e.path() != skip);
            walker.filter_map(|e| e.ok()).par_bridge().for_each(|e| {
                if prog.cancel.load(Ordering::Relaxed) || !e.file_type().is_file() {
                    return;
                }
                prog.files.fetch_add(1, Ordering::Relaxed);
                let size = match e.metadata() {
                    Ok(m) => m.len(),
                    Err(_) => return,
                };
                if size == 0 || size > MAX_SIZE {
                    return;
                }
                if let Some(f) = scan_file(e.path(), size, &db, &prog) {
                    prog.found.fetch_add(1, Ordering::Relaxed);
                    out.lock().unwrap().push(f);
                }
            });
        }
    });
    prog.done.store(true, Ordering::Relaxed);
}

// ---------------------------------------------------------------- quarantine
#[derive(Clone, Debug)]
pub struct QItem {
    pub id: String,
    pub original: PathBuf,
    pub reason: String,
}

fn index_path() -> PathBuf {
    quarantine_dir().join("index.tsv")
}

pub fn q_list() -> Vec<QItem> {
    fs::read_to_string(index_path())
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut p = l.splitn(3, '\t');
            Some(QItem { id: p.next()?.into(), original: PathBuf::from(p.next()?), reason: p.next()?.into() })
        })
        .collect()
}

fn q_save(items: &[QItem]) {
    let s: String = items.iter().map(|i| format!("{}\t{}\t{}\n", i.id, i.original.display(), i.reason.replace(['\n', '\t'], " "))).collect();
    let _ = fs::create_dir_all(quarantine_dir());
    let _ = fs::write(index_path(), s);
}

fn move_file(a: &Path, b: &Path) -> std::io::Result<()> {
    if fs::rename(a, b).is_ok() {
        return Ok(());
    }
    fs::copy(a, b)?;
    fs::remove_file(a)
}

/// Moves a file to quarantine (renamed to .quar so it cannot run). Refuses system folders.
pub fn quarantine(f: &Finding) -> Result<(), String> {
    let lower = f.path.to_string_lossy().to_lowercase();
    if lower.contains("\\windows\\") {
        return Err("Refused: file is inside the Windows folder".into());
    }
    let dir = quarantine_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let id = format!("{}_{}", f.sha.get(..12).unwrap_or("x"), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0));
    move_file(&f.path, &dir.join(format!("{id}.quar"))).map_err(|e| format!("{}: {e}", f.path.display()))?;
    let mut items = q_list();
    items.push(QItem { id, original: f.path.clone(), reason: f.reason.clone() });
    q_save(&items);
    Ok(())
}

pub fn restore(id: &str) -> Result<(), String> {
    let mut items = q_list();
    let i = items.iter().position(|x| x.id == id).ok_or("not found")?;
    let it = items[i].clone();
    if it.original.exists() {
        return Err("A file already exists at the original path".into());
    }
    if let Some(p) = it.original.parent() {
        let _ = fs::create_dir_all(p);
    }
    move_file(&quarantine_dir().join(format!("{id}.quar")), &it.original).map_err(|e| e.to_string())?;
    items.remove(i);
    q_save(&items);
    Ok(())
}

pub fn delete_forever(id: &str) -> Result<(), String> {
    let mut items = q_list();
    items.retain(|x| x.id != id);
    fs::remove_file(quarantine_dir().join(format!("{id}.quar"))).map_err(|e| e.to_string())?;
    q_save(&items);
    Ok(())
}

#[allow(dead_code)]
pub fn write_all(p: &Path, b: &[u8]) {
    if let Ok(mut f) = File::create(p) {
        let _ = f.write_all(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_and_restore() {
        let d = std::env::temp_dir().join(format!("rs_qtest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        unsafe { std::env::set_var("LOCALAPPDATA", d.join("data")); }
        let f = d.join("bad.exe");
        fs::write(&f, b"MZ-demo").unwrap();
        let fd = Finding { path: f.clone(), sev: Sev::Malware, reason: "t".into(), sha: "abcdef0123456789".into() };
        quarantine(&fd).unwrap();
        assert!(!f.exists());
        let l = q_list();
        assert_eq!(l.len(), 1);
        assert!(quarantine_dir().join(format!("{}.quar", l[0].id)).exists());
        restore(&l[0].id).unwrap();
        assert!(f.exists());
        assert!(q_list().is_empty());
        // delete permanently
        quarantine(&fd).unwrap();
        let id = q_list()[0].id.clone();
        delete_forever(&id).unwrap();
        assert!(q_list().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn double_extension() {
        assert!(double_ext("invoice.pdf.exe"));
        assert!(!double_ext("setup.exe"));
        assert!(!double_ext("archive.tar.gz"));
    }
}

//! Settings, scan history and hash-list updates, all kept in the app data folder.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// `{key}` is replaced by the Auth-Key. abuse.ch retired the old bazaar.abuse.ch/export/... addresses (HTTP 410).
pub const DEFAULT_HASH_URL: &str = "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv";
const OLD_HASH_URL: &str = "https://bazaar.abuse.ch/export/txt/sha256/recent/";

pub fn data_dir() -> PathBuf {
    let d = dirs::data_dir().unwrap_or_else(std::env::temp_dir).join("Vigil");
    let _ = fs::create_dir_all(&d);
    d
}

pub fn now_string() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M").to_string()
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Settings {
    #[serde(default)]
    pub dark: bool,
    #[serde(default = "default_url")]
    pub hash_url: String,
    #[serde(default)]
    pub last_update: String,
    /// Download the hash list automatically while the app is open.
    #[serde(default = "default_true")]
    pub auto_update: bool,
    /// Minutes between automatic updates (abuse.ch asks for at least 5).
    #[serde(default = "default_minutes")]
    pub auto_minutes: u32,
    /// abuse.ch Auth-Key. Stored only in the local settings file, never in the source code.
    #[serde(default)]
    pub auth_key: String,
    /// Live protection: scan new files in Downloads, Desktop and Startup while Vigil is open.
    #[serde(default = "default_true")]
    pub realtime: bool,
    /// Learning mode: ask VirusTotal about suspicious files (only the hash is sent).
    #[serde(default)]
    pub learning: bool,
    /// VirusTotal API key. Stored only in the local settings file.
    #[serde(default)]
    pub vt_key: String,
}

fn default_true() -> bool {
    true
}

fn default_minutes() -> u32 {
    5
}

fn default_url() -> String {
    DEFAULT_HASH_URL.to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self { dark: false, hash_url: default_url(), last_update: String::new(), auto_update: true, auto_minutes: 5, auth_key: String::new(), realtime: true, learning: false, vt_key: String::new() }
    }
}

impl Settings {
    pub fn load(dir: &Path) -> Self {
        let mut s: Settings = fs::read_to_string(dir.join("settings.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        if s.hash_url.trim() == OLD_HASH_URL {
            s.hash_url = default_url();
        }
        s
    }

    pub fn save(&self, dir: &Path) {
        if let Ok(s) = serde_json::to_string_pretty(self) {
            let _ = fs::write(dir.join("settings.json"), s);
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct HistoryEntry {
    pub time: String,
    pub kind: String,
    pub files: u64,
    pub threats: u64,
    pub secs: u64,
    pub stopped: bool,
}

pub fn load_history(dir: &Path) -> Vec<HistoryEntry> {
    fs::read_to_string(dir.join("history.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_history(dir: &Path, h: &[HistoryEntry]) {
    // keep the last 100 scans
    let start = h.len().saturating_sub(100);
    if let Ok(s) = serde_json::to_string_pretty(&h[start..]) {
        let _ = fs::write(dir.join("history.json"), s);
    }
}

/// Decode a text file the way Windows tools may have written it:
/// UTF-8 (with or without BOM), UTF-16 LE/BE (PowerShell's `>` redirect and Notepad's "Unicode" produce this),
/// or anything else (decoded lossily, bad bytes become U+FFFD and never match a hash).
pub fn decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    let utf16 = |rest: &[u8], le: bool| -> String {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) })
            .collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, false);
    }
    // UTF-16 without a BOM: plain ASCII text has a zero byte in every second position
    if bytes.len() >= 4 && bytes.len() % 2 == 0 {
        let sample = &bytes[..bytes.len().min(64)];
        let odd_zero = sample.chunks_exact(2).filter(|c| c[1] == 0 && c[0] != 0).count();
        let even_zero = sample.chunks_exact(2).filter(|c| c[0] == 0 && c[1] != 0).count();
        let pairs = sample.len() / 2;
        if odd_zero * 10 >= pairs * 8 {
            return utf16(bytes, true);
        }
        if even_zero * 10 >= pairs * 8 {
            return utf16(bytes, false);
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// What one line of a hash file turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// Empty line or `#` comment: not counted at all.
    Ignored,
    /// A valid SHA-256, already lowercase.
    Hash(String),
    /// Something else (wrong length, not hexadecimal, ...).
    Invalid,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Classify one line. Removes BOM, spaces, tabs, quotes and `\r`, lowercases the hash.
/// Accepts a bare hash, a hash followed by a note, a hash written with spaces between the bytes
/// (old `certutil` output) and CSV rows with several hash columns (MD5, SHA-1 and SHA3 values have
/// other lengths and are ignored).
pub fn classify_line(line: &str) -> Line {
    let clean = line.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}' || c == '\0');
    if clean.is_empty() || clean.starts_with('#') {
        return Line::Ignored;
    }
    // 1. the whole line is a hash (optionally in quotes)
    let bare = clean.trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace());
    if is_sha256(bare) {
        return Line::Hash(bare.to_ascii_lowercase());
    }
    // 2. first run of exactly 64 hex digits (hash + note, CSV, `Get-FileHash` table, `sha256sum` output)
    let mut run = String::new();
    for ch in clean.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_hexdigit() {
            run.push(ch);
        } else {
            if run.len() == 64 {
                return Line::Hash(run.to_ascii_lowercase());
            }
            run.clear();
        }
    }
    // 3. hash split by spaces / colons ("e3 b0 c4 ...")
    let squeezed: String = clean.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if is_sha256(&squeezed) {
        return Line::Hash(squeezed.to_ascii_lowercase());
    }
    Line::Invalid
}

/// Pull the SHA-256 from every line of some text (comments and bad lines are skipped).
pub fn parse_hashes(text: &str) -> HashSet<String> {
    text.lines()
        .filter_map(|l| match classify_line(l) {
            Line::Hash(h) => Some(h),
            _ => None,
        })
        .collect()
}

fn read_hash_file(path: &Path) -> Result<String, String> {
    fs::read(path).map(|b| decode_text(&b)).map_err(|e| format!("Could not read file: {e}"))
}

/// Merge new hashes into `hashes.txt`. Returns how many were new.
fn merge_hashes(dir: &Path, new: HashSet<String>) -> Result<usize, String> {
    if new.is_empty() {
        return Err("No SHA-256 hashes found in that data".into());
    }
    let path = dir.join("hashes.txt");
    let mut all = read_hash_file(&path).map(|s| parse_hashes(&s)).unwrap_or_default();
    let before = all.len();
    all.extend(new);
    let added = all.len() - before;
    let mut lines: Vec<String> = all.into_iter().collect();
    lines.sort();
    fs::write(&path, lines.join("\n") + "\n").map_err(|e| format!("Could not save hash list: {e}"))?;
    Ok(added)
}

pub fn download_hashes(url: &str, auth_key: &str, dir: &Path) -> Result<usize, String> {
    let key = auth_key.trim();
    let mut url = url.trim().to_string();
    if url.contains("{key}") {
        if key.is_empty() {
            return Err("Enter your abuse.ch Auth-Key first.".into());
        }
        url = url.replace("{key}", key);
    }
    let mut req = ureq::get(&url)
        .set("User-Agent", "vigil-antivirus/0.1")
        .timeout(Duration::from_secs(60));
    if !key.is_empty() {
        req = req.set("Auth-Key", key);
    }
    // never put the URL (it may contain the key) into an error message
    let resp = req.call().map_err(|e| match e {
        ureq::Error::Status(401, _) | ureq::Error::Status(403, _) => {
            "The server refused the request. Check your Auth-Key.".to_string()
        }
        ureq::Error::Status(404, _) => "Address not found (404). Reset the URL to the default.".to_string(),
        ureq::Error::Status(410, _) => "abuse.ch retired this address (410). Reset the URL to the default.".to_string(),
        ureq::Error::Status(code, _) => format!("The server answered with status {code}."),
        ureq::Error::Transport(t) => format!("Network error: {}", t.kind()),
    })?;
    let mut body = String::new();
    resp.into_reader()
        .take(64 * 1024 * 1024)
        .read_to_string(&mut body)
        .map_err(|e| format!("Could not read the download: {e}"))?;
    merge_hashes(dir, parse_hashes(&body))
}

/// Result of importing a hash file.
#[derive(Debug, Default)]
pub struct ImportOutcome {
    /// Hashes that were not in the active list yet (already appended to `hashes.txt`).
    pub new_hashes: Vec<String>,
    /// Lines that were duplicates (of the active list or of an earlier line) or not valid SHA-256 values.
    pub skipped: usize,
}

impl ImportOutcome {
    pub fn message(&self) -> String {
        format!("{} adet yeni hash eklendi, {} adet mükerrer/geçersiz satır atlandı", self.new_hashes.len(), self.skipped)
    }
}

/// Read a text/CSV file line by line, keep valid SHA-256 hashes that the active list does not have yet,
/// and append them to `hashes.txt`. The caller adds `new_hashes` to its in-memory set.
pub fn import_hash_file(file: &Path, dir: &Path, active: &HashSet<String>) -> Result<ImportOutcome, String> {
    let text = read_hash_file(file)?;
    let mut out = ImportOutcome::default();
    let mut seen: HashSet<String> = HashSet::new();
    let mut lines = 0usize;
    let mut valid = 0usize;
    for line in text.lines() {
        match classify_line(line) {
            Line::Ignored => {}
            Line::Invalid => {
                lines += 1;
                out.skipped += 1;
            }
            Line::Hash(h) => {
                lines += 1;
                valid += 1;
                if active.contains(&h) || !seen.insert(h.clone()) {
                    out.skipped += 1;
                } else {
                    out.new_hashes.push(h);
                }
            }
        }
    }
    if lines == 0 {
        return Err("The file is empty (no hash lines found).".into());
    }
    if valid == 0 {
        return Err(format!("No valid SHA-256 hashes found ({} line(s) skipped).", out.skipped));
    }
    if !out.new_hashes.is_empty() {
        use std::io::Write;
        let path = dir.join("hashes.txt");
        // make sure the existing file ends with a newline before appending
        let needs_nl = fs::read(&path).map(|b| !b.is_empty() && b.last() != Some(&b'\n')).unwrap_or(false);
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("Could not open hashes.txt: {e}"))?;
        let mut buf = String::new();
        if needs_nl {
            buf.push('\n');
        }
        for h in &out.new_hashes {
            buf.push_str(h);
            buf.push('\n');
        }
        f.write_all(buf.as_bytes()).map_err(|e| format!("Could not save hash list: {e}"))?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_valid_hashes() {
        let good = "a".repeat(64);
        let text = format!("# comment {good}\n{good} some note\nnot-a-hash\n{}\n", "G".repeat(64));
        let set = parse_hashes(&text);
        assert_eq!(set.len(), 1);
        assert!(set.contains(&good));
    }

    #[test]
    fn parses_csv_with_several_hash_columns() {
        let sha256 = "0123456789abcdef".repeat(4);
        let md5 = "b".repeat(32);
        let sha1 = "c".repeat(40);
        let sha3 = "d".repeat(96);
        let text = format!("# header\n\"2026-12-12 10:00:00\",\"{sha256}\",\"{md5}\",\"{sha1}\",\"{sha3}\",\"exe\"\n");
        let set = parse_hashes(&text);
        assert_eq!(set.len(), 1);
        assert!(set.contains(&sha256));
    }

    #[test]
    fn decode_handles_bom_and_utf16() {
        let h = "ab".repeat(32);
        let mut utf8 = vec![0xEF, 0xBB, 0xBF];
        utf8.extend_from_slice(format!("{h}\r\n").as_bytes());
        assert!(parse_hashes(&decode_text(&utf8)).contains(&h));

        let mut le = vec![0xFF, 0xFE];
        for u in format!("{}\r\n", h.to_uppercase()).encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        assert!(parse_hashes(&decode_text(&le)).contains(&h));

        // UTF-16 LE without BOM
        let mut nobom = Vec::new();
        for u in format!("{h}\n").encode_utf16() {
            nobom.extend_from_slice(&u.to_le_bytes());
        }
        assert!(parse_hashes(&decode_text(&nobom)).contains(&h));
    }

    #[test]
    fn classify_cleans_whitespace_case_and_spaced_hashes() {
        let h = "0123456789abcdef".repeat(4);
        assert_eq!(classify_line(&format!("  \u{feff}{}\t\r", h.to_uppercase())), Line::Hash(h.clone()));
        assert_eq!(classify_line(&format!("\"{h}\"")), Line::Hash(h.clone()));
        let spaced: Vec<String> = h.as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        assert_eq!(classify_line(&spaced.join(" ")), Line::Hash(h.clone()));
        assert_eq!(classify_line("# comment"), Line::Ignored);
        assert_eq!(classify_line("   "), Line::Ignored);
        assert_eq!(classify_line("not a hash"), Line::Invalid);
        assert_eq!(classify_line(&"a".repeat(63)), Line::Invalid);
    }

    #[test]
    fn import_adds_new_hashes_and_counts_skipped() {
        let base = std::env::temp_dir().join(format!("vigil_import_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let file = base.join("in.txt");
        fs::write(&file, format!("\u{feff}{a}\r\n{b}\r\n{a}\r\nxyz\r\n\r\n# note\r\n{c}")).unwrap();
        let active: HashSet<String> = [c.clone()].into_iter().collect();

        let out = import_hash_file(&file, &base, &active).unwrap();
        assert_eq!(out.new_hashes.len(), 2); // a and b
        assert_eq!(out.skipped, 3); // duplicate a, invalid xyz, c already active
        let saved = parse_hashes(&fs::read_to_string(base.join("hashes.txt")).unwrap());
        assert!(saved.contains(&a) && saved.contains(&b) && !saved.contains(&c));

        // importing the same file again adds nothing but is not an error
        let active2: HashSet<String> = [a.clone(), b.clone(), c.clone()].into_iter().collect();
        let again = import_hash_file(&file, &base, &active2).unwrap();
        assert_eq!(again.new_hashes.len(), 0);

        // garbage only -> error
        let junk = base.join("junk.txt");
        fs::write(&junk, "hello\nworld\n").unwrap();
        assert!(import_hash_file(&junk, &base, &active2).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}

/// Add a hash to `learned.txt` (the hashes Vigil learned from VirusTotal). Returns false if it was already there or the write failed.
pub fn append_learned_hash(dir: &Path, sha256: &str) -> bool {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let path = dir.join("learned.txt");
    let existing = fs::read(&path).map(|b| decode_text(&b)).unwrap_or_default();
    if existing.lines().any(|l| l.trim().eq_ignore_ascii_case(sha256)) {
        return false;
    }
    let _ = fs::create_dir_all(dir);
    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&sha256.to_lowercase());
    text.push('\n');
    fs::write(path, text).is_ok()
}

#[cfg(test)]
mod learned_tests {
    use super::*;

    #[test]
    fn learned_hashes_are_saved_once_and_loaded() {
        let d = std::env::temp_dir().join(format!("vigil_learned_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let h = "ab".repeat(32);
        assert!(append_learned_hash(&d, &h));
        assert!(!append_learned_hash(&d, &h.to_uppercase()));
        assert!(!append_learned_hash(&d, "not a hash"));
        assert!(crate::scanner::load_hashes(&d).contains(&h));
        let _ = fs::remove_dir_all(&d);
    }
}

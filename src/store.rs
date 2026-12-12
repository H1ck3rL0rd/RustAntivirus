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
        Self { dark: false, hash_url: default_url(), last_update: String::new(), auto_update: true, auto_minutes: 5, auth_key: String::new() }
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

/// Pull the SHA-256 (the first run of exactly 64 hex digits) from every line of some text.
/// Works for one-hash-per-line lists and for CSV files with several hash columns
/// (MD5, SHA-1 and SHA3 values have other lengths and are ignored).
pub fn parse_hashes(text: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for line in text.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        let mut run = String::new();
        for ch in line.chars().chain(std::iter::once(' ')) {
            if ch.is_ascii_hexdigit() {
                run.push(ch);
            } else {
                if run.len() == 64 {
                    // the SHA-256 column comes before any other 64-digit value (e.g. a file name)
                    out.insert(run.to_ascii_lowercase());
                    break;
                }
                run.clear();
            }
        }
    }
    out
}

/// Merge new hashes into `hashes.txt`. Returns how many were new.
fn merge_hashes(dir: &Path, new: HashSet<String>) -> Result<usize, String> {
    if new.is_empty() {
        return Err("No SHA-256 hashes found in that data".into());
    }
    let path = dir.join("hashes.txt");
    let mut all = fs::read_to_string(&path).map(|s| parse_hashes(&s)).unwrap_or_default();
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

pub fn import_hash_file(file: &Path, dir: &Path) -> Result<usize, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("Could not read file: {e}"))?;
    merge_hashes(dir, parse_hashes(&text))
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
}

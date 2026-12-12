//! Settings, scan history and hash-list updates, all kept in the app data folder.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_HASH_URL: &str = "https://bazaar.abuse.ch/export/txt/sha256/recent/";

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
    /// abuse.ch Auth-Key. Stored only in the local settings file, never in the source code.
    #[serde(default)]
    pub auth_key: String,
}

fn default_url() -> String {
    DEFAULT_HASH_URL.to_string()
}

impl Default for Settings {
    fn default() -> Self {
        Self { dark: false, hash_url: default_url(), last_update: String::new(), auth_key: String::new() }
    }
}

impl Settings {
    pub fn load(dir: &Path) -> Self {
        fs::read_to_string(dir.join("settings.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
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

/// Pull every valid SHA-256 (first word of a line) out of some text.
pub fn parse_hashes(text: &str) -> HashSet<String> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|t| t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|t| t.to_ascii_lowercase())
        .collect()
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
    // abuse.ch accepts the key as an `Auth-Key` header and as an `auth-key` URL parameter
    if !key.is_empty() && !url.to_ascii_lowercase().contains("auth-key=") {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str("auth-key=");
        url.push_str(key);
    }
    let mut req = ureq::get(&url)
        .set("User-Agent", "vigil-antivirus/0.1")
        .timeout(Duration::from_secs(60));
    if !key.is_empty() {
        req = req.set("Auth-Key", key);
    }
    let resp = req.call().map_err(|e| match e {
        ureq::Error::Status(401, _) | ureq::Error::Status(403, _) => {
            "The server refused the request. Check your Auth-Key.".to_string()
        }
        other => format!("Download failed: {other}"),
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
        let text = format!("# comment\n{good} some note\nnot-a-hash\n{}\n", "G".repeat(64));
        let set = parse_hashes(&text);
        assert_eq!(set.len(), 1);
        assert!(set.contains(&good));
    }
}

//! Download a community YARA rule package (a .zip with .yar files) and unpack the rule files into
//! `<data dir>/rules/community/`. The rules are not shipped inside Vigil: they have their own authors and licences.

use std::io::{Cursor, Read, Write};
use std::path::Path;

pub const DEFAULT_RULES_URL: &str = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
pub const COMMUNITY_DIR: &str = "community";
const MAX_DOWNLOAD: u64 = 80 * 1024 * 1024;
const MAX_RULE_FILE: u64 = 64 * 1024 * 1024;

/// Returns the number of rule files written.
pub fn download_rules(url: &str, data_dir: &Path) -> Result<usize, String> {
    let resp = ureq::get(url).timeout(Duration::from_secs(120)).call().map_err(|e| match e {
        ureq::Error::Status(code, _) => format!("download failed (HTTP {code})"),
        _ => "download failed (no connection?)".to_string(),
    })?;
    let mut bytes = Vec::new();
    resp.into_reader().take(MAX_DOWNLOAD + 1).read_to_end(&mut bytes).map_err(|e| format!("download failed: {e}"))?;
    if bytes.len() as u64 > MAX_DOWNLOAD {
        return Err("download is too large".to_string());
    }
    install_zip(&bytes, &data_dir.join("rules").join(COMMUNITY_DIR))
}

use std::time::Duration;

/// Unpack every .yar / .yara file of the zip into `dest` (flat, by file name). Old files are replaced
/// only after at least one rule file was found, so a bad download never removes working rules.
pub fn install_zip(bytes: &[u8], dest: &Path) -> Result<usize, String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "the download is not a zip file".to_string())?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..zip.len().min(500) {
        let entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.is_file() || entry.size() > MAX_RULE_FILE {
            continue;
        }
        let name = match Path::new(entry.name()).file_name() {
            Some(n) => n.to_string_lossy().to_string(),
            None => continue,
        };
        let lower = name.to_lowercase();
        if !(lower.ends_with(".yar") || lower.ends_with(".yara")) {
            continue;
        }
        let mut data = Vec::new();
        entry.take(MAX_RULE_FILE).read_to_end(&mut data).map_err(|e| format!("could not unpack {name}: {e}"))?;
        files.push((name, data));
    }
    if files.is_empty() {
        return Err("no rule files found in the download".to_string());
    }
    std::fs::create_dir_all(dest).map_err(|e| format!("cannot create rules folder: {e}"))?;
    if let Ok(rd) = std::fs::read_dir(dest) {
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            if p.extension().map_or(false, |x| x == "yar" || x == "yara") {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    for (name, data) in &files {
        let mut f = std::fs::File::create(dest.join(name)).map_err(|e| format!("cannot write {name}: {e}"))?;
        f.write_all(data).map_err(|e| format!("cannot write {name}: {e}"))?;
    }
    Ok(files.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (n, d) in entries {
            w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn only_rule_files_are_unpacked_and_old_ones_replaced() {
        let d = std::env::temp_dir().join(format!("vigil_rules_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("old.yar"), "rule Old { condition: false }").unwrap();
        let z = zip_bytes(&[("packages/core/rules.yar", b"rule A { condition: true }"), ("packages/core/readme.md", b"x"), ("../evil.yar", b"rule B { condition: true }")]);
        let n = install_zip(&z, &d).unwrap();
        assert_eq!(n, 2); // "../evil.yar" is stored by file name only, inside dest
        assert!(!d.join("old.yar").exists());
        assert!(d.join("rules.yar").exists());
        assert!(d.join("evil.yar").exists());
        assert!(!d.join("readme.md").exists());
        assert!(!d.parent().unwrap().join("evil.yar").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bad_download_keeps_existing_rules() {
        let d = std::env::temp_dir().join(format!("vigil_rules_bad_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("keep.yar"), "rule Keep { condition: false }").unwrap();
        assert!(install_zip(b"not a zip", &d).is_err());
        assert!(install_zip(&zip_bytes(&[("a.txt", b"x")]), &d).is_err());
        assert!(d.join("keep.yar").exists());
        let _ = std::fs::remove_dir_all(&d);
    }
}

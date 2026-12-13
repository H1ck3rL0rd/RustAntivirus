//! Look inside ZIP archives: most downloaded malware arrives packed in a .zip.
//!
//! Limits keep this safe against "zip bombs": a maximum number of entries, a maximum size per entry
//! (read through `take`, so a lying header cannot make us read more) and a total budget per archive.
//! Password-protected entries cannot be read and are skipped.

use crate::scanner::{hash_reader, Severity, DOC_EXTS};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const MAX_ENTRIES: usize = 5000;
const MAX_ENTRY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
/// Archives bigger than this are not opened.
pub const MAX_ARCHIVE_BYTES: u64 = 256 * 1024 * 1024;

pub struct ArchiveHit {
    pub severity: Severity,
    pub reason: String,
    pub sha256: Option<String>,
}

pub fn scan_zip(path: &Path, hashes: &HashSet<String>) -> Option<ArchiveHit> {
    let file = File::open(path).ok()?;
    let mut zip = zip::ZipArchive::new(file).ok()?;
    let mut total = 0u64;
    let mut best: Option<ArchiveHit> = None;
    for i in 0..zip.len().min(MAX_ENTRIES) {
        let entry = match zip.by_index(i) {
            Ok(e) => e,
            Err(_) => continue, // password protected or damaged entry
        };
        if !entry.is_file() || entry.size() == 0 || entry.size() > MAX_ENTRY_BYTES {
            continue;
        }
        total += entry.size();
        if total > MAX_TOTAL_BYTES {
            break;
        }
        let name = entry.name().to_string();
        let ext = Path::new(&name).extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        let info = match hash_reader(entry.take(MAX_ENTRY_BYTES), false) {
            Ok(i) => i,
            Err(_) => continue,
        };
        if hashes.contains(&info.digest) {
            return Some(ArchiveHit {
                severity: Severity::High,
                reason: format!("Known malware hash inside archive: {name}"),
                sha256: Some(info.digest),
            });
        }
        if info.is_mz && DOC_EXTS.contains(&ext.as_str()) && ext != "zip" && best.is_none() {
            best = Some(ArchiveHit {
                severity: Severity::Medium,
                reason: format!("Program disguised as .{ext} inside archive: {name}"),
                sha256: None,
            });
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let mut w = zip::ZipWriter::new(File::create(path).unwrap());
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("vigil_zip_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn known_hash_inside_zip_is_high() {
        let d = dir("hash");
        let bad = b"pretend this is malware";
        let mut hashes = HashSet::new();
        hashes.insert(hash_reader(&bad[..], false).unwrap().digest);
        let z = d.join("a.zip");
        make_zip(&z, &[("readme.txt", b"hello"), ("sub/evil.bin", bad)]);
        let hit = scan_zip(&z, &hashes).expect("must be flagged");
        assert_eq!(hit.severity, Severity::High);
        assert!(hit.reason.contains("sub/evil.bin"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn program_disguised_as_picture_inside_zip_is_medium() {
        let d = dir("mz");
        let z = d.join("b.zip");
        make_zip(&z, &[("photo.jpg", b"MZ\x90\x00 fake program bytes")]);
        let hit = scan_zip(&z, &HashSet::new()).expect("must be flagged");
        assert_eq!(hit.severity, Severity::Medium);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn clean_and_broken_archives_are_quiet() {
        let d = dir("clean");
        let z = d.join("c.zip");
        make_zip(&z, &[("notes.txt", b"just text"), ("pic.jpg", b"\xff\xd8\xff not a program")]);
        assert!(scan_zip(&z, &HashSet::new()).is_none());
        let broken = d.join("broken.zip");
        std::fs::write(&broken, b"this is not a zip at all").unwrap();
        assert!(scan_zip(&broken, &HashSet::new()).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }
}

//! Quarantine: move flagged files into a private folder and remember where they came from.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize, Deserialize, Clone)]
pub struct QItem {
    pub id: String,
    pub original: String,
    pub reason: String,
    pub sha256: String,
    pub time: String,
    pub size: u64,
    /// Stored scrambled (XOR) so other security tools do not trip over the quarantined file. Old items are plain.
    #[serde(default)]
    pub enc: bool,
}

pub struct Quarantine {
    pub dir: PathBuf,
    pub items: Vec<QItem>,
}

fn move_file(from: &Path, to: &Path) -> Result<(), String> {
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    // different drive: copy, then remove the original
    fs::copy(from, to).map_err(|e| format!("copy failed: {e}"))?;
    if let Err(e) = fs::remove_file(from) {
        let _ = fs::remove_file(to);
        return Err(format!("could not remove original: {e}"));
    }
    Ok(())
}

/// Scramble or unscramble a stream: XOR with a fixed key. Same call both ways.
/// This is obfuscation (a quarantined file can no longer be run or recognised by scanners), not secrecy.
fn xor_copy(from: &Path, to: &Path) -> Result<(), String> {
    use std::io::{Read, Write};
    const KEY: &[u8] = b"VigilQuarantine-\x5a\xa5\x3c\xc3\x96\x69\x0f\xf0Vgl!!!";
    let mut r = fs::File::open(from).map_err(|e| format!("open failed: {e}"))?;
    let mut w = fs::File::create(to).map_err(|e| format!("create failed: {e}"))?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut pos = 0usize;
    let res = (|| -> std::io::Result<()> {
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            for b in &mut buf[..n] {
                *b ^= KEY[pos % KEY.len()];
                pos += 1;
            }
            w.write_all(&buf[..n])?;
        }
        w.flush()
    })();
    if let Err(e) = res {
        drop(w);
        let _ = fs::remove_file(to);
        return Err(format!("write failed: {e}"));
    }
    Ok(())
}

/// Copy scrambled/unscrambled, then remove the source. The destination is removed again if the source cannot be deleted.
fn move_xor(from: &Path, to: &Path) -> Result<(), String> {
    xor_copy(from, to)?;
    if let Err(e) = fs::remove_file(from) {
        let _ = fs::remove_file(to);
        return Err(format!("could not remove original: {e}"));
    }
    Ok(())
}

impl Quarantine {
    pub fn load(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        let items = fs::read_to_string(dir.join("index.json"))
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        Self { dir, items }
    }

    fn save(&self) {
        if let Ok(s) = serde_json::to_string_pretty(&self.items) {
            let _ = fs::write(self.dir.join("index.json"), s);
        }
    }

    fn file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.quar"))
    }

    pub fn add(&mut self, path: &Path, reason: &str, sha: Option<&str>) -> Result<(), String> {
        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let id = format!("{nanos:x}");
        move_xor(path, &self.file(&id))?;
        self.items.push(QItem {
            id,
            original: path.display().to_string(),
            reason: reason.to_string(),
            sha256: sha.unwrap_or_default().to_string(),
            time: crate::store::now_string(),
            size,
            enc: true,
        });
        self.save();
        Ok(())
    }

    pub fn restore(&mut self, idx: usize) -> Result<PathBuf, String> {
        let item = self.items.get(idx).ok_or("item not found")?.clone();
        let mut target = PathBuf::from(&item.original);
        if target.exists() {
            let mut name = target.file_name().map(|n| n.to_os_string()).unwrap_or_default();
            name.push(".restored");
            target.set_file_name(name);
        }
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if item.enc {
            move_xor(&self.file(&item.id), &target)?;
        } else {
            move_file(&self.file(&item.id), &target)?;
        }
        self.items.remove(idx);
        self.save();
        Ok(target)
    }

    pub fn delete(&mut self, idx: usize) -> Result<(), String> {
        let item = self.items.get(idx).ok_or("item not found")?.clone();
        fs::remove_file(self.file(&item.id)).map_err(|e| format!("delete failed: {e}"))?;
        self.items.remove(idx);
        self.save();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_and_restore_roundtrip() {
        let base = std::env::temp_dir().join(format!("vigil_qtest_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let victim = base.join("victim.txt");
        fs::write(&victim, b"harmless test content").unwrap();

        let mut q = Quarantine::load(base.join("q"));
        q.add(&victim, "test", Some("abc")).unwrap();
        assert!(!victim.exists());
        assert_eq!(q.items.len(), 1);

        // stored scrambled: the bytes on disk differ from the original
        let stored = fs::read(q.dir.join(format!("{}.quar", q.items[0].id))).unwrap();
        assert_ne!(stored, b"harmless test content");
        assert_eq!(stored.len(), b"harmless test content".len());

        let back = q.restore(0).unwrap();
        assert_eq!(back, victim);
        assert_eq!(fs::read(&victim).unwrap(), b"harmless test content");
        assert!(q.items.is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn old_plain_items_still_restore() {
        let base = std::env::temp_dir().join(format!("vigil_qold_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("q")).unwrap();
        fs::write(base.join("q").join("abc.quar"), b"plain old data").unwrap();
        let idx = r#"[{"id":"abc","original":"ORIG","reason":"r","sha256":"","time":"t","size":14}]"#
            .replace("ORIG", &base.join("back.txt").display().to_string().replace('\\', "/"));
        fs::write(base.join("q").join("index.json"), idx).unwrap();
        let mut q = Quarantine::load(base.join("q"));
        assert!(!q.items[0].enc);
        let back = q.restore(0).unwrap();
        assert_eq!(fs::read(back).unwrap(), b"plain old data");
        let _ = fs::remove_dir_all(&base);
    }
}

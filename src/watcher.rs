//! Live protection: watch a few folders and scan every new or changed file as soon as it has finished
//! being written. Works only while Vigil is running.

use crate::scanner::{analyze_live, Threat};
use crate::yara::YaraEngine;
use eframe::egui;
use notify::{Event, EventKind, RecursiveMode, Watcher as _};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A file must keep the same size for this long before it is scanned (downloads grow slowly).
const SETTLE: Duration = Duration::from_millis(1500);
/// Give up on a file that keeps changing for this long.
const GIVE_UP: Duration = Duration::from_secs(600);
/// Browser / downloader temp names: scanned when they are renamed to their real name.
const PARTIAL_EXTS: &[&str] = &["crdownload", "part", "partial", "tmp", "download", "opdownload", "filepart"];

pub struct Watcher {
    _inner: notify::RecommendedWatcher,
    stop: Arc<AtomicBool>,
    pub dirs: Vec<PathBuf>,
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

struct Pending {
    first: Instant,
    last_event: Instant,
    last_size: Option<u64>,
}

pub fn is_partial(path: &Path) -> bool {
    path.extension().map_or(false, |e| PARTIAL_EXTS.contains(&e.to_string_lossy().to_lowercase().as_str()))
}

fn relevant(kind: &EventKind) -> bool {
    matches!(kind, EventKind::Create(_) | EventKind::Modify(_))
}

/// Start watching. `dirs` are (folder, include sub-folders). Folders that do not exist are skipped.
pub fn start(
    dirs: Vec<(PathBuf, bool)>,
    hashes: Arc<HashSet<String>>,
    yara: Arc<YaraEngine>,
    quarantine_dir: PathBuf,
    alerts: Sender<Threat>,
    ctx: egui::Context,
) -> Result<Watcher, String> {
    let (etx, erx) = channel::<notify::Result<Event>>();
    let mut inner = notify::recommended_watcher(move |ev| {
        let _ = etx.send(ev);
    })
    .map_err(|e| e.to_string())?;

    let mut watched = Vec::new();
    for (dir, recursive) in dirs {
        if !dir.is_dir() {
            continue;
        }
        let mode = if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        if inner.watch(&dir, mode).is_ok() {
            watched.push(dir);
        }
    }
    if watched.is_empty() {
        return Err("no folder could be watched".to_string());
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    std::thread::spawn(move || {
        let mut pending: HashMap<PathBuf, Pending> = HashMap::new();
        let mut done: HashMap<PathBuf, u64> = HashMap::new(); // already checked: path -> size
        while !stop2.load(Relaxed) {
            match erx.recv_timeout(Duration::from_millis(500)) {
                Ok(Ok(ev)) if relevant(&ev.kind) => {
                    for p in ev.paths {
                        if p.starts_with(&quarantine_dir) || is_partial(&p) {
                            continue;
                        }
                        let now = Instant::now();
                        pending.entry(p).and_modify(|e| e.last_event = now).or_insert(Pending { first: now, last_event: now, last_size: None });
                    }
                }
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }

            // check files that have been quiet for a while
            let ready: Vec<PathBuf> = pending.iter().filter(|(_, e)| e.last_event.elapsed() >= SETTLE).map(|(p, _)| p.clone()).collect();
            for path in ready {
                let size = match std::fs::metadata(&path) {
                    Ok(m) if m.is_file() => m.len(),
                    _ => {
                        pending.remove(&path); // deleted, renamed away or a folder
                        continue;
                    }
                };
                let e = pending.get_mut(&path).unwrap();
                if e.last_size != Some(size) && e.first.elapsed() < GIVE_UP {
                    e.last_size = Some(size); // still growing: look again next round
                    e.last_event = Instant::now() - SETTLE + Duration::from_millis(700);
                    continue;
                }
                pending.remove(&path);
                if done.get(&path) == Some(&size) {
                    continue; // same file as last time
                }
                if done.len() > 5000 {
                    done.clear();
                }
                done.insert(path.clone(), size);
                if let Some(t) = analyze_live(&path, &hashes, &yara) {
                    if alerts.send(t).is_err() {
                        return;
                    }
                    ctx.request_repaint();
                }
            }
        }
    });

    Ok(Watcher { _inner: inner, stop, dirs: watched })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_downloads_are_recognised() {
        assert!(is_partial(Path::new("/x/file.zip.crdownload")));
        assert!(is_partial(Path::new("/x/a.PART")));
        assert!(!is_partial(Path::new("/x/setup.exe")));
        assert!(!is_partial(Path::new("/x/noext")));
    }

    #[test]
    fn new_bad_file_raises_an_alert() {
        let d = std::env::temp_dir().join(format!("vigil_watch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let body = b"pretend this is malware (watcher test)";
        let mut hs = HashSet::new();
        hs.insert(crate::scanner::hash_reader(&body[..], false).unwrap().digest);
        let (tx, rx) = channel();
        let w = start(vec![(d.clone(), true)], Arc::new(hs), Arc::new(YaraEngine::empty()), d.join("q"), tx, egui::Context::default()).unwrap();

        std::fs::write(d.join("good.txt"), b"nothing wrong here").unwrap();
        std::fs::write(d.join("bad.bin"), body).unwrap();
        let t = rx.recv_timeout(Duration::from_secs(15)).expect("alert expected");
        assert!(t.path.ends_with("bad.bin"));
        assert_eq!(t.severity, crate::scanner::Severity::High);
        assert!(rx.recv_timeout(Duration::from_secs(3)).is_err(), "the clean file must not alert");
        drop(w);
        let _ = std::fs::remove_dir_all(&d);
    }
}

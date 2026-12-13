//! Learning mode: ask VirusTotal about the SHA-256 of suspicious files.
//!
//! Only the hash is sent, never the file. VirusTotal answers with how many antivirus engines flag that file
//! (Malwarebytes is one of them). The free API allows 4 requests per minute and 500 per day, so a worker thread
//! asks one at a time with a pause in between.

use eframe::egui;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::time::Duration;

pub const API_BASE: &str = "https://www.virustotal.com/api/v3";
/// The API address. `VIGIL_VT_BASE` may point to a server on this computer (127.0.0.1) for testing; nothing else is accepted.
pub fn api_base() -> String {
    match std::env::var("VIGIL_VT_BASE") {
        Ok(b) if b.starts_with("http://127.0.0.1:") || b.starts_with("http://localhost:") => b,
        _ => API_BASE.to_string(),
    }
}

/// Pause between two requests (free key: 4 per minute).
pub const GAP: Duration = Duration::from_secs(16);
/// Requests per run of the program (free key: 500 per day).
const SESSION_LIMIT: u32 = 400;
/// This many engines must flag a file before Vigil treats it as known malware.
pub const MALICIOUS_THRESHOLD: u32 = 3;

#[derive(Clone, Debug, PartialEq)]
pub enum Vt {
    /// VirusTotal has never seen this file.
    Unknown,
    Known {
        malicious: u32,
        suspicious: u32,
        /// Engines that gave an opinion (flagged + harmless + undetected).
        total: u32,
        /// `Some(true)` if Malwarebytes flags it, `Some(false)` if it does not, `None` if it did not take part.
        malwarebytes: Option<bool>,
    },
}

impl Vt {
    pub fn is_malware(&self) -> bool {
        matches!(self, Vt::Known { malicious, .. } if *malicious >= MALICIOUS_THRESHOLD)
    }

    pub fn label(&self) -> String {
        match self {
            Vt::Unknown => "VirusTotal: file not known".to_string(),
            Vt::Known { malicious, suspicious, total, malwarebytes } => {
                let mb = match malwarebytes {
                    Some(true) => ", Malwarebytes: flagged",
                    Some(false) => ", Malwarebytes: clean",
                    None => "",
                };
                let sus = if *suspicious > 0 { format!(" (+{suspicious} suspicious)") } else { String::new() };
                format!("VirusTotal: {malicious}/{total} engines flag it{sus}{mb}")
            }
        }
    }
}

/// Read a VirusTotal `files/{hash}` answer.
pub fn parse_report(text: &str) -> Result<Vt, String> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| "unexpected answer from VirusTotal".to_string())?;
    let attrs = v.get("data").and_then(|d| d.get("attributes")).ok_or("unexpected answer from VirusTotal")?;
    let stats = attrs.get("last_analysis_stats").ok_or("VirusTotal has no analysis for this file yet")?;
    let n = |k: &str| stats.get(k).and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let (malicious, suspicious) = (n("malicious"), n("suspicious"));
    let total = malicious + suspicious + n("harmless") + n("undetected");
    let malwarebytes = attrs
        .get("last_analysis_results")
        .and_then(|r| r.get("Malwarebytes"))
        .and_then(|e| e.get("category"))
        .and_then(|c| c.as_str())
        .and_then(|c| match c {
            "malicious" | "suspicious" => Some(true),
            "harmless" | "undetected" => Some(false),
            _ => None,
        });
    Ok(Vt::Known { malicious, suspicious, total, malwarebytes })
}

/// One lookup. Errors are short, human-readable and never contain the key.
pub fn lookup(base: &str, key: &str, sha256: &str) -> Result<Vt, String> {
    let url = format!("{base}/files/{sha256}");
    match ureq::get(&url).set("x-apikey", key).timeout(Duration::from_secs(30)).call() {
        Ok(resp) => {
            let text = resp.into_string().map_err(|_| "could not read the answer".to_string())?;
            parse_report(&text)
        }
        Err(ureq::Error::Status(404, _)) => Ok(Vt::Unknown),
        Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(403, _)) => Err("VirusTotal rejected the API key".to_string()),
        Err(ureq::Error::Status(429, _)) => Err("VirusTotal limit reached, try later".to_string()),
        Err(ureq::Error::Status(code, _)) => Err(format!("VirusTotal error (HTTP {code})")),
        Err(_) => Err("VirusTotal not reachable".to_string()),
    }
}

pub struct VtClient {
    pub key: String,
    tx: Sender<String>,
    pub rx: Receiver<(String, Result<Vt, String>)>,
}

impl VtClient {
    pub fn spawn(base: String, key: String, gap: Duration, ctx: egui::Context) -> Self {
        let (tx, req_rx) = channel::<String>();
        let (res_tx, rx) = channel();
        let k = key.clone();
        std::thread::spawn(move || {
            let mut used = 0u32;
            while let Ok(sha) = req_rx.recv() {
                let res = if used >= SESSION_LIMIT { Err("daily limit reached".to_string()) } else { lookup(&base, &k, &sha) };
                used += 1;
                let rejected = matches!(&res, Err(e) if e.contains("API key"));
                if res_tx.send((sha, res)).is_err() {
                    return;
                }
                ctx.request_repaint();
                if rejected {
                    return; // a wrong key will not become right by asking again
                }
                std::thread::sleep(gap);
            }
        });
        Self { key, tx, rx }
    }

    pub fn ask(&self, sha256: &str) {
        let _ = self.tx.send(sha256.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const SAMPLE: &str = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":12,"suspicious":1,"undetected":50,"harmless":5,"timeout":0,"type-unsupported":3},
        "last_analysis_results":{"Malwarebytes":{"category":"malicious","result":"Trojan.Agent"},"Other":{"category":"undetected","result":null}}}}}"#;

    #[test]
    fn report_is_parsed() {
        let v = parse_report(SAMPLE).unwrap();
        assert_eq!(v, Vt::Known { malicious: 12, suspicious: 1, total: 68, malwarebytes: Some(true) });
        assert!(v.is_malware());
        assert!(v.label().contains("12/68") && v.label().contains("Malwarebytes: flagged"));
    }

    #[test]
    fn few_detections_do_not_count_as_malware() {
        let t = r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":2,"suspicious":0,"undetected":60,"harmless":0},"last_analysis_results":{"Malwarebytes":{"category":"undetected"}}}}}"#;
        let v = parse_report(t).unwrap();
        assert!(!v.is_malware());
        assert!(v.label().contains("Malwarebytes: clean"));
        assert!(parse_report("not json").is_err());
        assert!(parse_report("{}").is_err());
    }

    /// Tiny local HTTP server: answers every request with `status` and `body`, and sends back the request text.
    fn serve(status: u16, body: &'static str) -> (String, std::sync::mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = match s {
                    Ok(s) => s,
                    Err(_) => return,
                };
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let _ = tx.send(String::from_utf8_lossy(&buf[..n]).to_string());
                let reply = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(reply.as_bytes());
            }
        });
        (base, rx)
    }

    #[test]
    fn lookup_sends_the_key_header_and_only_the_hash() {
        let (base, rx) = serve(200, SAMPLE);
        let sha = "a".repeat(64);
        let v = lookup(&base, "SECRETKEY", &sha).unwrap();
        assert!(v.is_malware());
        let req = rx.recv_timeout(Duration::from_secs(5)).unwrap().to_lowercase();
        assert!(req.starts_with(&format!("get /files/{sha} ")));
        assert!(req.contains("x-apikey: secretkey"));
    }

    #[test]
    fn http_errors_become_short_messages_without_the_key() {
        let (b404, _r) = serve(404, "{}");
        assert_eq!(lookup(&b404, "K", &"b".repeat(64)).unwrap(), Vt::Unknown);
        let (b401, _r) = serve(401, "{}");
        let e = lookup(&b401, "TOPSECRET", &"b".repeat(64)).unwrap_err();
        assert!(e.contains("API key") && !e.contains("TOPSECRET"));
        let (b429, _r) = serve(429, "{}");
        assert!(lookup(&b429, "K", &"b".repeat(64)).unwrap_err().contains("limit"));
        assert!(lookup("http://127.0.0.1:1", "K", &"b".repeat(64)).unwrap_err().contains("not reachable"));
    }

    #[test]
    fn worker_answers_requests() {
        let (base, _rx) = serve(200, SAMPLE);
        let c = VtClient::spawn(base, "K".into(), Duration::from_millis(10), egui::Context::default());
        c.ask("sha1");
        c.ask("sha2");
        let (s1, r1) = c.rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let (s2, _r2) = c.rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!((s1.as_str(), s2.as_str()), ("sha1", "sha2"));
        assert!(r1.unwrap().is_malware());
    }
}

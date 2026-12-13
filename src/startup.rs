#![cfg_attr(not(windows), allow(dead_code))] // the registry and task readers only run on Windows
//! Places where programs make themselves start automatically (Windows): the Run / RunOnce registry keys
//! and scheduled tasks. The programs they point to are scanned as part of the Quick scan.
//!
//! The parsing is plain text handling, so it is tested on every platform; only reading the registry and
//! the task folder happens on Windows.

use std::path::PathBuf;

const PROGRAM_EXTS: &[&str] = &[".exe", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".js", ".jse", ".vbe", ".wsf", ".lnk"];

/// Replace `%NAME%` with the value of the environment variable (unknown names stay as they are).
fn expand_env(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) => {
                let name = &after[..end];
                match std::env::var(name).or_else(|_| std::env::var(name.to_uppercase())) {
                    Ok(v) if !name.is_empty() => out.push_str(&v),
                    _ => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            None => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Pick the program path out of a command line like `"C:\Program Files\A\a.exe" /silent` or `C:\x\y.exe -k`.
pub fn exe_from_command(cmd: &str) -> Option<PathBuf> {
    let cmd = expand_env(cmd.trim());
    if let Some(rest) = cmd.strip_prefix('"') {
        let end = rest.find('"')?;
        let p = &rest[..end];
        return if p.is_empty() { None } else { Some(PathBuf::from(p)) };
    }
    // unquoted: grow the path word by word until it ends with a program extension
    let mut acc = String::new();
    for word in cmd.split(' ') {
        if !acc.is_empty() {
            acc.push(' ');
        }
        acc.push_str(word);
        let lower = acc.to_lowercase();
        if PROGRAM_EXTS.iter().any(|e| lower.ends_with(e)) {
            return Some(PathBuf::from(acc));
        }
    }
    None
}

/// Parse the output of `reg query <key>`: lines like `    Name    REG_SZ    <command>`.
pub fn parse_reg_query(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        for kind in ["REG_EXPAND_SZ", "REG_SZ"] {
            if let Some(pos) = line.find(&format!("    {kind}    ")) {
                let value = line[pos + kind.len() + 8..].trim();
                if !value.is_empty() {
                    out.push(value.to_string());
                }
                break;
            }
        }
    }
    out
}

/// Pull the `<Command>` entries out of a scheduled task XML file.
pub fn parse_task_xml(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(s) = rest.find("<Command>") {
        let after = &rest[s + "<Command>".len()..];
        match after.find("</Command>") {
            Some(e) => {
                let raw = after[..e].trim();
                let cmd = raw.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
                if !cmd.is_empty() {
                    out.push(cmd);
                }
                rest = &after[e + "</Command>".len()..];
            }
            None => break,
        }
    }
    out
}

/// Program files started automatically at logon. Empty on systems other than Windows.
#[cfg(windows)]
pub fn persistence_paths() -> Vec<PathBuf> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const NO_WINDOW: u32 = 0x0800_0000;

    let keys = [
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ];
    let mut cmds: Vec<String> = Vec::new();
    for key in keys {
        if let Ok(o) = Command::new("reg").args(["query", key]).creation_flags(NO_WINDOW).output() {
            cmds.extend(parse_reg_query(&String::from_utf8_lossy(&o.stdout)));
        }
    }
    let tasks = std::env::var("SystemRoot").map(|r| PathBuf::from(r).join("System32").join("Tasks")).ok();
    if let Some(dir) = tasks {
        for e in walkdir::WalkDir::new(dir).max_depth(4).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file()) {
            if let Ok(bytes) = std::fs::read(e.path()) {
                cmds.extend(parse_task_xml(&crate::store::decode_text(&bytes)));
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    cmds.iter().filter_map(|c| exe_from_command(c)).filter(|p| p.is_file() && seen.insert(p.clone())).collect()
}

#[cfg(not(windows))]
pub fn persistence_paths() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_lines_give_the_program() {
        assert_eq!(exe_from_command(r#""C:\Program Files\A B\a.exe" /silent"#), Some(PathBuf::from(r"C:\Program Files\A B\a.exe")));
        assert_eq!(exe_from_command(r"C:\Tools\run.exe -k now"), Some(PathBuf::from(r"C:\Tools\run.exe")));
        assert_eq!(exe_from_command(r"C:\Program Files\Some App\go.exe /x"), Some(PathBuf::from(r"C:\Program Files\Some App\go.exe")));
        assert_eq!(exe_from_command("rundll32 something"), None);
        assert_eq!(exe_from_command(""), None);
    }

    #[test]
    fn environment_variables_are_expanded() {
        std::env::set_var("VIGIL_T_DIR", "/opt/x");
        assert_eq!(expand_env("%VIGIL_T_DIR%/a.exe"), "/opt/x/a.exe");
        assert_eq!(expand_env("%NOPE_NOT_SET%/a.exe"), "%NOPE_NOT_SET%/a.exe");
        assert_eq!(expand_env("100% sure"), "100% sure");
    }

    #[test]
    fn registry_output_is_parsed() {
        let text = "\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n    OneDrive    REG_SZ    \"C:\\Program Files\\OneDrive\\OneDrive.exe\" /background\n    Updater    REG_EXPAND_SZ    %APPDATA%\\u\\up.exe\n\n";
        let v = parse_reg_query(text);
        assert_eq!(v, vec![r#""C:\Program Files\OneDrive\OneDrive.exe" /background"#.to_string(), r"%APPDATA%\u\up.exe".to_string()]);
    }

    #[test]
    fn task_xml_commands_are_found() {
        let xml = r#"<Task><Actions><Exec><Command>"C:\A &amp; B\t.exe"</Command><Arguments>-x</Arguments></Exec><Exec><Command>C:\z.exe</Command></Exec></Actions></Task>"#;
        assert_eq!(parse_task_xml(xml), vec![r#""C:\A & B\t.exe""#.to_string(), r"C:\z.exe".to_string()]);
    }
}

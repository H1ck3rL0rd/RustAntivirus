// Embeds assets/icon.ico into the Windows .exe (file icon in Explorer, taskbar, installer shortcuts).
fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    #[cfg(windows)]
    {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "Vigil Antivirus");
        res.set("FileDescription", "Vigil Antivirus");
        if let Err(e) = res.compile() {
            // do not fail the whole build just because the resource compiler is missing
            println!("cargo:warning=could not embed the exe icon: {e}");
        }
    }
}

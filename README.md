# RustScan: fast on-demand scanner (Rust + egui)

* **Quick scan**: Temp, Downloads, Desktop, AppData (incl. Startup), ProgramData, Public.
* **Full scan <drive>** and **Scan folder**.
* Parallel (all CPU cores). Only programs/scripts are hashed (PE "MZ" files and .exe .dll .scr .bat .ps1 .vbs .js .hta .lnk .jar .msi ...).
* **Detection**
  1. SHA-256 signatures: built-in EICAR test file + your own `hashes.txt` (one hash per line, optional name after a comma).
     Put it next to rustscan.exe or in `%LOCALAPPDATA%\RustScan\hashes.txt`.
     You can paste hash lists from MalwareBazaar (bazaar.abuse.ch, "recent additions" export).
  2. Heuristics (report "Suspicious" / "Check", can be false positives): double extension (invoice.pdf.exe),
     program disguised as picture/document, scripts using encoded/hidden PowerShell or download-and-run,
     packed (high-entropy) programs in Temp/AppData/ProgramData.
* **Quarantine**: file is moved to `%LOCALAPPDATA%\RustScan\Quarantine` and renamed `.quar`. Restore / Delete from the Quarantine tab.
  Files inside `C:\Windows` are never touched.
* Console mode for testing: `rustscan.exe --scan C:\Some\Folder`

Not a replacement for Windows Defender: it has no cloud/behaviour detection and only knows the hashes you give it.

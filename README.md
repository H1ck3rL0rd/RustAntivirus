# ThunderScan: fast on-demand scanner (Rust + egui)

* **Quick scan**: Temp, Downloads, Desktop, AppData (incl. Startup), ProgramData, Public.
* **Full scan <drive>** and **Scan folder**.
* Parallel (all CPU cores). Only programs/scripts are hashed (PE "MZ" files and .exe .dll .scr .bat .ps1 .vbs .js .hta .lnk .jar .msi ...).
* **Detection**
  1. SHA-256 signatures: built-in EICAR test file + your own `hashes.txt` (one hash per line, optional name after a comma).
     Put it next to thunderscan.exe or in `%LOCALAPPDATA%\ThunderScan\hashes.txt`.
     You can paste hash lists from MalwareBazaar (bazaar.abuse.ch, "recent additions" export).
  2. Heuristics (report "Suspicious" / "Check", can be false positives): double extension (invoice.pdf.exe),
     program disguised as picture/document, scripts using encoded/hidden PowerShell or download-and-run,
     packed (high-entropy) programs in Temp/AppData/ProgramData.
* **Quarantine**: file is moved to `%LOCALAPPDATA%\ThunderScan\Quarantine` and renamed `.quar`. Restore / Delete from the Quarantine tab.
  Files inside `C:\Windows` are never touched.
* Console mode for testing: `thunderscan.exe --scan C:\Some\Folder`

Not a replacement for Windows Defender: it has no cloud/behaviour detection and only knows the hashes you give it.

## Real-time protection and tray (Windows)
* Closing the window hides ThunderScan to the tray; the tray icon menu has Open / Pause-resume protection / Exit.
* **Protection** tab: choose watched folders (Downloads by default), auto-quarantine of known malware, "Start with Windows" (`--tray` starts hidden).
* A new file is scanned only after its size stops changing (browser `.crdownload` / `.part` files are ignored until renamed).
* **Memory policy:** while a download is being handled there is no limit; when idle the app keeps itself under 100 MB
  (frees results, trims its working set). It is a soft limit, not a hard cap.
* Headless test mode: `thunderscan --watch C:\Folder`

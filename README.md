# Vigil Antivirus

A small hobby antivirus for Windows (and Linux), written in Rust with a desktop window.
Light and dark themes, quick / full / custom scans, quarantine, scan history and updatable threat lists.

> This is a learning project. It is **not** a replacement for Windows Defender or a commercial antivirus.
> It has no real-time protection and only catches what is on its hash list plus a few simple tricks.

## Download (Windows)

Get the installer or the portable zip from the
[Releases page](https://github.com/H1ck3rL0rd/RustAntivirus/releases/latest).

## What it does

- **Quick scan**: Downloads, Desktop, Documents, temp files, `AppData\Local\Programs` and the Startup folder.
- **Full scan**: every file on every drive.
- **Custom scan**: any folder or USB drive you pick.
- **Detection**
  - *High*: the file's SHA-256 is on the known-malware hash list.
  - *Medium*: a program disguised as a document or picture (for example an `.exe` renamed to `holiday.pdf`).
  - *Low*: double extensions such as `invoice.pdf.exe`.
  - *High*: a YARA rule from the `rules/` folder matches (reported as `YARA: <rule name>`).
  - *Medium*: a program (.exe/.dll/...) with very high entropy, typical for packed or encrypted malware.
- **Quarantine**: flagged files are moved to a private folder and stored scrambled (XOR obfuscation, not strong encryption). They can be restored or deleted (delete asks for confirmation).
- **Skipped files**: files that are locked, unreadable or larger than 256 MB are counted and shown after a scan.
- **Updates**: download hash lists (one SHA-256 per line) from a URL, or import a text file.
  The default URL is the abuse.ch MalwareBazaar "recent" export (`mb-api.abuse.ch/v2/...`, CSV). It needs a free Auth-Key from abuse.ch:
  create one at the abuse.ch Authentication Portal and paste it into the Updates tab.
  The key is saved only on your computer (never in this repository).
  While Vigil is open it refreshes the list automatically every 5 minutes (changeable, off-switch in the Updates tab).
- **History**: every scan is logged.
- Pause, resume and stop a running scan.

Settings, hash lists, history and the quarantine folder live in your user data folder under `Vigil`
(on Windows: `%APPDATA%\Vigil`).

## Test it safely

The built-in list contains the hash of the harmless **EICAR test file**, the standard way to test antivirus software.
Create a text file containing the official EICAR string (see eicar.org), put it in Downloads and run a quick scan.
Your real antivirus may flag it too; that is expected.

## Build from source

Install Rust from https://rustup.rs, then:

```bash
cargo run --release
cargo test
```

On Linux you may need: `sudo apt install libxkbcommon-dev libwayland-dev libgtk-3-dev`.

## Release (maintainers)

Create a release with a tag such as `v0.1.0` on GitHub. The workflow in `.github/workflows/release.yml`
builds the Windows installer, the portable zip and the standalone exe, and attaches them to the release.

## New in 0.3.0

- **Live protection**: while Vigil is open it watches Downloads, Desktop and the Startup folder and scans new files once they stop growing. It does not run when Vigil is closed (there is no background service yet). Switch it off on the Home screen.
- **ZIP scanning**: files inside .zip archives are hashed and checked (size and entry limits protect against zip bombs; password-protected entries cannot be read).
- **Startup items** (Windows): programs in the Run / RunOnce registry keys and in scheduled tasks are part of the Quick scan.
- **Community YARA rules**: Updates tab, "Download community rules" fetches the YARA-Forge core package into `<data folder>\rules\community`. The rules belong to their authors and are not bundled. Matches from community rules are reported as Medium, your own rules as High.
- **Fewer false alarms**: files made by Inno Setup, NSIS or WiX are not judged by entropy; a PE file that has a signature block (presence only, validity is NOT verified) is reported as Low instead of Medium.


## New in 0.4.0: learning mode (VirusTotal)

Updates tab, "Learning mode": paste a free VirusTotal API key and switch it on. For Medium / Low findings Vigil asks VirusTotal how many antivirus engines (Malwarebytes among them) flag the file. Only the SHA-256 hash is sent, never the file. If at least 3 engines flag it, the finding becomes High and the hash is kept in `learned.txt` in the Vigil data folder, so copies of the file are recognised later. The free key allows 4 requests per minute and 500 per day; Vigil asks one hash every 16 seconds. The key is stored only in your local settings file.

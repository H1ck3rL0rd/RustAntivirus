#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId={{7D3C2B1A-5E4F-4A86-9C0B-2F1E8A6D4B93}
AppName=Vigil Antivirus
AppVersion={#AppVersion}
DefaultDirName={autopf}\Vigil Antivirus
DefaultGroupName=Vigil Antivirus
OutputDir=dist
OutputBaseFilename=Vigil-Antivirus-Setup-{#AppVersion}
Compression=lzma
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64
UninstallDisplayIcon={app}\vigil-antivirus.exe
SetupIconFile=assets\icon.ico

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "target\release\vigil-antivirus.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "rules\*"; DestDir: "{app}\rules"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Vigil Antivirus"; Filename: "{app}\vigil-antivirus.exe"
Name: "{autodesktop}\Vigil Antivirus"; Filename: "{app}\vigil-antivirus.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\vigil-antivirus.exe"; Description: "Launch Vigil Antivirus"; Flags: nowait postinstall skipifsilent

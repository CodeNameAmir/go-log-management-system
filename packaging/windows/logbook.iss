; Inno Setup script for LogBook (System-Wide Windows Installer)

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

#ifndef BinaryPath
  #define BinaryPath "..\..\dist\logbook-portable-windows-amd64.exe"
#endif

#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

#define AppName "LogBook"
#define AppExeName "logbook.exe"
#define AppPublisher "CodeNameAmir"
#define AppURL "https://github.com/CodeNameAmir/go-log-management-system"

[Setup]
AppId={{8E9B2F4A-7C31-4D56-9A12-3F8E6C0B4D71}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\..\icon.ico
UninstallDisplayIcon={app}\{#AppExeName}
OutputDir={#OutputDir}
OutputBaseFilename=logbook-setup-windows-amd64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "startupicon"; Description: "Start LogBook automatically when Windows starts"; GroupDescription: "Startup:"

[Files]
Source: "{#BinaryPath}"; DestDir: "{app}"; DestName: "{#AppExeName}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon
Name: "{commonstartup}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: startupicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

; User data in %APPDATA%\logbook is intentionally preserved on uninstall/upgrade.

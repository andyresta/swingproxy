; SwingPRO installer (Inno Setup 6.3+ / 7).
; Build everything with:  powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
; Or compile only:        ISCC.exe installer\swingpro.iss   (after cargo build --release)

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#define AppName "SwingPRO"
#define AppExe "swingpro.exe"
#define BinDir "..\target\release"

[Setup]
; Keep AppId the same in every version: it is how updates and uninstall find the app.
AppId={{8F3C2A61-5B7E-4D2A-9C1F-3E6B7A9D4C21}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppName}
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AppName}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; Program Files + full VPN mode both need Administrator.
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\dist
OutputBaseFilename=SwingPRO-Setup-{#AppVersion}
SetupIconFile=..\app\assets\swingpro.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName}
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
; The app is closed by our own code below (gracefully, so it restores routes/DNS).
CloseApplications=no

[Languages]
; Bundled with the repo so CI (and any machine) builds without the
; user-contributed language file installed in Inno Setup.
Name: "id"; MessagesFile: "Indonesian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
id.DeleteSettings=Hapus juga pengaturan SwingPRO (termasuk link server)?
en.DeleteSettings=Also delete SwingPRO settings (including the server link)?

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "{#BinDir}\swingpro.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\swingpro-cli.exe"; DestDir: "{app}"; Flags: ignoreversion
; Wintun driver DLL (amd64) for full VPN mode, from https://www.wintun.net
Source: "wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
; Start as the normal user; the app asks for Administrator itself when full VPN mode is used.
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[Code]
// Ask a running SwingPRO to close (like clicking X), so it disconnects and
// restores routes/DNS; force it only if it does not exit within ~10 s.
procedure CloseSwingPRO();
var
  Code, I: Integer;
begin
  if not Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Exit;
  if Code <> 0 then
    Exit; // not running
  for I := 1 to 40 do
  begin
    Sleep(250);
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, Code);
    if Code <> 0 then
      Exit; // gone
  end;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(500);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  CloseSwingPRO();
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    CloseSwingPRO();
  if CurUninstallStep = usPostUninstall then
    if SuppressibleMsgBox(CustomMessage('DeleteSettings'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      DelTree(ExpandConstant('{userappdata}\{#AppName}'), True, True, True);
end;

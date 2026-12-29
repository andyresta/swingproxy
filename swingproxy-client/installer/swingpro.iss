; SwingPRO installer (Inno Setup 6.3+ / 7).
; Build everything with:  powershell -ExecutionPolicy Bypass -File installer\build-installer.ps1
; Or compile only:        ISCC.exe installer\swingpro.iss   (after cargo build --release)

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
; Windows file versions are numbers only: 0.2.8-1 becomes 0.2.8.1 (build-installer.ps1).
#ifndef FileVersion
  #define FileVersion AppVersion
#endif
#define AppName "SwingPRO"
#define AppExe "swingpro.exe"
#define SvcExe "swingpro-svc.exe"
#define BinDir "..\target\release"

[Setup]
; Keep AppId the same in every version: it is how updates and uninstall find the app.
AppId={{8F3C2A61-5B7E-4D2A-9C1F-3E6B7A9D4C21}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppName}
VersionInfoVersion={#FileVersion}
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
; Background service (SYSTEM) for full VPN mode: the app itself never needs Administrator.
Source: "{#BinDir}\{#SvcExe}"; DestDir: "{app}"; Flags: ignoreversion
; Wintun driver DLL (amd64) for full VPN mode, from https://www.wintun.net
Source: "wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
; Install (or update) and start the SwingPRO service.
Filename: "{app}\{#SvcExe}"; Parameters: "install"; StatusMsg: "Memasang layanan SwingPRO..."; Flags: runhidden waituntilterminated
; "Jadikan jumper": other PCs may reach SwingPRO on TCP 45445 (and find it by a UDP 45445 search) (only swingpro.exe;
; SwingPRO itself accepts only local/private networks unless told otherwise).
; Deleted first so an update does not add it twice.
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""SwingPRO Jumper"""; StatusMsg: "Mengizinkan port jumper di firewall..."; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""SwingPRO Jumper"" dir=in action=allow protocol=TCP localport=45445 program=""{app}\{#AppExe}"" profile=any"; Flags: runhidden waituntilterminated
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""SwingPRO Jumper"" dir=in action=allow protocol=UDP localport=45445 program=""{app}\{#AppExe}"" profile=any"; Flags: runhidden waituntilterminated
; Start as the normal user: full VPN mode goes through the service.
Filename: "{app}\{#AppExe}"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent runasoriginaluser
; Update started from SwingPRO itself (/SILENT /RELAUNCH=1 or =connect): open it again.
Filename: "{app}\{#AppExe}"; Parameters: "{code:RelaunchParams}"; Flags: nowait runasoriginaluser; Check: RelaunchAfterUpdate

[UninstallRun]
; Disconnects (restoring routes/DNS), stops and removes the service.
Filename: "{app}\{#SvcExe}"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "SwingPROService"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""SwingPRO Jumper"""; Flags: runhidden waituntilterminated; RunOnceId: "SwingPROFirewall"

[Code]
// SwingPRO's "Update sekarang" runs this installer with /SILENT /RELAUNCH=...
function RelaunchAfterUpdate: Boolean;
begin
  Result := WizardSilent and (ExpandConstant('{param:relaunch|0}') <> '0');
end;

// /RELAUNCH=connect: SwingPRO was connected, connect again.
function RelaunchParams(Param: String): String;
begin
  if CompareText(ExpandConstant('{param:relaunch|0}'), 'connect') = 0 then
    Result := '--autoconnect'
  else
    Result := '';
end;

// Stops a running SwingPRO before files are replaced or removed.
// `Exe --quit` (0.2.7+) asks it to quit for real: it disconnects and restores
// routes/DNS, then exits. Closing its window (taskkill without /F) only hides
// it to the tray since 0.2.5, so an older version is stopped by force after a
// short wait; that is safe, network settings are crash-safe.
procedure CloseSwingPRO(Exe: String);
var
  Code, I: Integer;
begin
  if FileExists(Exe) then
    Exec(Exe, '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
  for I := 1 to 6 do
  begin
    if not Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, Code) then
      Exit;
    if Code <> 0 then
      Exit; // not running (any more)
    Sleep(500);
  end;
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM {#AppExe}', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Sleep(500);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  // The new swingpro.exe knows --quit even when the installed one does not.
  ExtractTemporaryFile('{#AppExe}');
  CloseSwingPRO(ExpandConstant('{tmp}\{#AppExe}'));
  // The service holds its exe: stop it (it disconnects first) before files
  // are replaced; [Run] starts the new one.
  ExtractTemporaryFile('{#SvcExe}');
  Exec(ExpandConstant('{tmp}\{#SvcExe}'), 'stop', '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    CloseSwingPRO(ExpandConstant('{app}\{#AppExe}'));
  if CurUninstallStep = usPostUninstall then
    if SuppressibleMsgBox(CustomMessage('DeleteSettings'), mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
      DelTree(ExpandConstant('{userappdata}\{#AppName}'), True, True, True);
end;

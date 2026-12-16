; Link VPN Windows x64 installer.
; Built by packaging/build_windows.py, which passes:
;   /DMyAppVersion=<VERSION> /DSetupStagingDir=<dir> /DSetupOutputDir=<dir>
; The staging directory holds link-core.exe, the self-contained GUI publish,
; wintun.dll and the license/doc files. The wizard is Chinese through the
; bundled zh_CN.isl translation.

#ifndef MyAppVersion
  #define MyAppVersion "0.4.0"
#endif
#ifndef SetupStagingDir
  #define SetupStagingDir "..\..\dist\windows\staging"
#endif
#ifndef SetupOutputDir
  #define SetupOutputDir "..\..\dist\windows"
#endif

#define MyAppName "Link VPN"

[Setup]
AppId={{F0AE80A0-0988-42AD-9910-6A36747C0B8E}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Link VPN contributors
VersionInfoVersion={#MyAppVersion}
DefaultDirName={autopf}\LinkVPN
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile={#SetupStagingDir}\app.ico
OutputDir={#SetupOutputDir}
OutputBaseFilename=LinkVPN-{#MyAppVersion}-setup-x64
UninstallDisplayName={#MyAppName}
UninstallDisplayIcon={app}\app.ico
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes

[Languages]
Name: "zh_CN"; MessagesFile: "zh_CN.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; Flags: unchecked

[Files]
Source: "{#SetupStagingDir}\link-core.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SetupStagingDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SetupStagingDir}\app.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SetupStagingDir}\gui\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#SetupStagingDir}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SetupStagingDir}\THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SetupStagingDir}\wintun-prebuilt-binaries-license.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SetupStagingDir}\WINDOWS.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SetupStagingDir}\VERSION"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Link VPN"; Filename: "{app}\LinkVPN.exe"; IconFilename: "{app}\app.ico"
Name: "{autodesktop}\Link VPN"; Filename: "{app}\LinkVPN.exe"; Tasks: desktopicon; IconFilename: "{app}\app.ico"

[Run]
Filename: "{app}\link-core.exe"; Parameters: "--windows-service install"; WorkingDir: "{app}"; \
  Flags: runhidden waituntilterminated; StatusMsg: "{cm:StatusRegisterService}"

[UninstallRun]
Filename: "{app}\link-core.exe"; Parameters: "--windows-service uninstall"; WorkingDir: "{app}"; \
  Flags: runhidden waituntilterminated; RunOnceId: "LinkVPNServiceUninstall"

[Code]
{ On upgrade, stop the running service so its binary is not locked while Inno
  replaces the files. The stop is graceful: the core unwinds its routes first.
  A non-zero exit only means the service was absent or slow to stop; the
  post-install check below verifies the end state. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  NeedsRestart := False;
  Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -Command "$s = Get-Service -Name ''LinkVPN'' -ErrorAction SilentlyContinue; if ($s) { Stop-Service $s -Force; $s.WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(20)) }"',
    '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

{ Verify the service registration actually happened after the Run step. }
procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
  Ok: Boolean;
begin
  if CurStep <> ssPostInstall then Exit;
  Ok := Exec(ExpandConstant('{sys}\sc.exe'), 'query LinkVPN', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  if not Ok or (ResultCode <> 0) then
    MsgBox(ExpandConstant('{cm:ServiceRegisterFailed}'), mbError, MB_OK);
end;

{ Uninstall: ask before removing per-user configuration and saved passwords.
  The service itself is stopped and removed by the Go uninstall command in the
  UninstallRun section, which runs before Inno deletes any file. }
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Answer: Integer;
begin
  if CurUninstallStep <> usUninstall then Exit;
  Answer := MsgBox(ExpandConstant('{cm:UninstallDataQuestion}'),
    mbConfirmation, MB_YESNO or MB_DEFBUTTON2);
  if Answer = IDYES then
    DelTree(ExpandConstant('{localappdata}\LinkVPN'), True, True, True);
end;
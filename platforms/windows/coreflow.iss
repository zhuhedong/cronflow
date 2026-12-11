; CoreFlow Windows Setup & In-Place Upgrade Script (Inno Setup 6)
; Compiles via ISCC.exe in GitHub Actions or local Windows builds.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.2"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\target\bundle\coreflow-windows"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "CoreFlow-" + MyAppVersion + "-windows-x86_64-setup"
#endif

[Setup]
; Fixed AppId guarantees seamless in-place upgrades and automatic previous install dir detection
AppId={{7E8C4B91-2D3F-4F8A-9C51-6B4E2A19D0F3}
AppName=CoreFlow
AppVersion={#MyAppVersion}
AppVerName=CoreFlow {#MyAppVersion}
AppPublisher=CoreFlow
DefaultDirName={autopf}\CoreFlow
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
SetupIconFile=AppIcon.ico
UninstallDisplayIcon={app}\coreflow-gui.exe
UninstallDisplayName=CoreFlow
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=no
UsedUserAreasWarning=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Launch CoreFlow automatically at Windows sign-in"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\coreflow-gui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\coreflow-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\README-WINDOWS.txt"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#SourceDir}\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#SourceDir}\cores\*"; DestDir: "{app}\cores"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist

[Icons]
Name: "{autoprograms}\CoreFlow"; Filename: "{app}\coreflow-gui.exe"
Name: "{autodesktop}\CoreFlow"; Filename: "{app}\coreflow-gui.exe"; Tasks: desktopicon

[Registry]
; Optional Launch at Sign-in (matches in-app Settings toggle under HKCU\...\Run)
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CoreFlow"; ValueData: """{app}\coreflow-gui.exe"""; Flags: uninsdeletevalue; Tasks: autostart

; Subscription Deep-Link URL Protocols (coreflow://, clash://, clashmeta://, flclash://)
Root: HKA; Subkey: "Software\Classes\coreflow"; ValueType: string; ValueName: ""; ValueData: "URL:CoreFlow Protocol"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\coreflow"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\coreflow\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"",0"
Root: HKA; Subkey: "Software\Classes\coreflow\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"" ""%1"""

Root: HKA; Subkey: "Software\Classes\clash"; ValueType: string; ValueName: ""; ValueData: "URL:Clash Subscription Protocol"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\clash"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\clash\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"",0"
Root: HKA; Subkey: "Software\Classes\clash\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"" ""%1"""

Root: HKA; Subkey: "Software\Classes\clashmeta"; ValueType: string; ValueName: ""; ValueData: "URL:ClashMeta Subscription Protocol"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\clashmeta"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\clashmeta\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"",0"
Root: HKA; Subkey: "Software\Classes\clashmeta\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"" ""%1"""

Root: HKA; Subkey: "Software\Classes\flclash"; ValueType: string; ValueName: ""; ValueData: "URL:FlClash Subscription Protocol"; Flags: uninsdeletekey
Root: HKA; Subkey: "Software\Classes\flclash"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""
Root: HKA; Subkey: "Software\Classes\flclash\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"",0"
Root: HKA; Subkey: "Software\Classes\flclash\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\coreflow-gui.exe"" ""%1"""

[Run]
Filename: "{app}\coreflow-gui.exe"; Description: "{cm:LaunchProgram,CoreFlow}"; Flags: nowait postinstall skipifsilent
Filename: "{app}\coreflow-gui.exe"; Flags: nowait postinstall skipifnotsilent

[Code]
procedure StopCoreFlowProcesses(RecoverNetwork: Boolean);
var
  ResultCode: Integer;
  TaskkillPath: String;
  ServiceExe: String;
begin
  TaskkillPath := ExpandConstant('{sys}\taskkill.exe');
  Exec(TaskkillPath, '/F /IM coreflow-gui.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(TaskkillPath, '/F /T /IM coreflow-service.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Sleep(400);

  if RecoverNetwork then
  begin
    ServiceExe := ExpandConstant('{app}\coreflow-service.exe');
    if FileExists(ServiceExe) then
    begin
      Exec(ServiceExe, '--recover-network', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
      Sleep(200);
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  { Cleanly stop running GUI & background service + sidecar tree before in-place upgrade }
  StopCoreFlowProcesses(False);
  Result := '';
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    { Ensure active proxy is stopped and Windows system proxy is restored before removing binaries }
    StopCoreFlowProcesses(True);
  end;
end;

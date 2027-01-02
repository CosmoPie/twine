; Inno Setup 6 installer & clean uninstaller for Twine (Windows 11 x64)

#ifndef MyAppVersion
  #define MyAppVersion "0.3.1"
#endif

#define MyAppName "Twine"
#define MyAppExeName "twine.exe"
#define MySvcExeName "twine-svc.exe"
#define MySvcName "TwineService"
#define MyAppMutex "Local\TwineDesktopSingleInstance"
#define MyAppPublisher "CosmoPie"
#define MyAppURL "https://github.com/CosmoPie/twine"

[Setup]
AppId={{8E3C4B1A-9F22-4C7D-A6E5-1B3D5F7A9C10}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\{#MyAppName}
DisableDirPage=no
UsePreviousAppDir=yes
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=Twine-{#MyAppVersion}-win64-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UsedUserAreasWarning=no
CloseApplications=yes
CloseApplicationsFilter=*.exe
RestartApplications=no
SetupIconFile=..\apps\desktop\assets\twine.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "installservice"; Description: "Install TwineService for TUN mode (recommended, no daily UAC prompts)"; GroupDescription: "System integration:"
Name: "urischeme"; Description: "Register twine:// URI scheme for one-click imports"; GroupDescription: "System integration:"
Name: "autostart"; Description: "Start Twine automatically with Windows"; GroupDescription: "System integration:"; Flags: unchecked
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
Source: "..\dist\Twine-{#MyAppVersion}-win64-portable\twine.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\Twine-{#MyAppVersion}-win64-portable\twine-svc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\Twine-{#MyAppVersion}-win64-portable\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\Twine-{#MyAppVersion}-win64-portable\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\Twine-{#MyAppVersion}-win64-portable\THIRD_PARTY_LICENSES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\Twine-{#MyAppVersion}-win64-portable\LICENSES\*"; DestDir: "{app}\LICENSES"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\Twine-{#MyAppVersion}-win64-portable\vendor\cores\*"; DestDir: "{app}\vendor\cores"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
; Optional Windows autostart (HKCU, removed cleanly on uninstall)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Twine"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

; Optional twine:// URI scheme (HKCU, removed cleanly on uninstall; never overwrites third-party happ://)
Root: HKCU; Subkey: "Software\Classes\twine"; ValueType: string; ValueName: ""; ValueData: "URL:Twine Protocol"; Flags: uninsdeletekey; Tasks: urischeme
Root: HKCU; Subkey: "Software\Classes\twine"; ValueType: string; ValueName: "URL Protocol"; ValueData: ""; Tasks: urischeme
Root: HKCU; Subkey: "Software\Classes\twine\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"",0"; Tasks: urischeme
Root: HKCU; Subkey: "Software\Classes\twine\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#MyAppExeName}"" --deep-link ""%1"""; Tasks: urischeme

[Run]
Filename: "{app}\{#MySvcExeName}"; Parameters: "--install"; Flags: runhidden waituntilterminated; Tasks: installservice; StatusMsg: "Installing and starting TwineService..."
Filename: "{app}\{#MyAppExeName}"; Description: "Launch Twine"; Flags: nowait postinstall skipifsilent

[Code]
const
  SC_MANAGER_CONNECT = $0001;
  SERVICE_QUERY_STATUS = $0004;
  SERVICE_STOP = $0020;
  DELETE_ACCESS = $00010000;
  SERVICE_CONTROL_STOP = $00000001;
  SERVICE_STOPPED = $00000001;
  INTERNET_OPTION_SETTINGS_CHANGED = 39;
  INTERNET_OPTION_REFRESH = 37;

type
  TServiceStatus = record
    dwServiceType: DWORD;
    dwCurrentState: DWORD;
    dwControlsAccepted: DWORD;
    dwWin32ExitCode: DWORD;
    dwServiceSpecificExitCode: DWORD;
    dwCheckPoint: DWORD;
    dwWaitHint: DWORD;
  end;

function OpenSCManagerW(lpMachineName, lpDatabaseName: string; dwDesiredAccess: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenServiceW(hSCManager: THandle; lpServiceName: string; dwDesiredAccess: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(hService: THandle; var lpServiceStatus: TServiceStatus): LongInt;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function ControlService(hService: THandle; dwControl: DWORD; var lpServiceStatus: TServiceStatus): LongInt;
  external 'ControlService@advapi32.dll stdcall';
function DeleteService(hService: THandle): LongInt;
  external 'DeleteService@advapi32.dll stdcall';
function CloseServiceHandle(hSCObject: THandle): LongInt;
  external 'CloseServiceHandle@advapi32.dll stdcall';
function InternetSetOptionW(hInternet: THandle; dwOption: DWORD; lpBuffer: LongInt; dwBufferLength: DWORD): LongInt;
  external 'InternetSetOptionW@wininet.dll stdcall';

var
  PurgeUserData: Boolean;

function HasCmdLineSwitch(const SwitchName: string): Boolean;
var
  I: Integer;
begin
  Result := False;
  for I := 1 to ParamCount do
  begin
    if CompareText(ParamStr(I), SwitchName) = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function GetSystem32Tool(const ToolName: string): string;
begin
  Result := AddBackslash(ExpandConstant('{sys}')) + ToolName;
end;

procedure StopTwineDesktop(const TwineExePath: string);
var
  ResultCode: Integer;
  Attempts: Integer;
begin
  { 1. Prefer graceful shutdown via hardened single-instance pipe so cores disconnect and tray icon clears. }
  if FileExists(TwineExePath) then
  begin
    Exec(TwineExePath, '--quit', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    for Attempts := 1 to 35 do
    begin
      if not CheckForMutexes('{#MyAppMutex}') then
        Exit;
      Sleep(100);
    end;
  end;

  { 2. Fallback: force-close twine.exe if it did not exit (e.g. older build without --quit or hung UI). }
  if CheckForMutexes('{#MyAppMutex}') then
  begin
    Exec(GetSystem32Tool('taskkill.exe'), '/F /IM {#MyAppExeName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(350);
  end;
end;

function StopAndOptionalDeleteTwineService(DeleteAfterStop: Boolean): Boolean;
var
  Scm: THandle;
  Svc: THandle;
  Access: DWORD;
  Status: TServiceStatus;
  Attempts: Integer;
begin
  Result := True;
  Access := SERVICE_QUERY_STATUS or SERVICE_STOP;
  if DeleteAfterStop then
    Access := Access or DELETE_ACCESS;

  Scm := OpenSCManagerW('', '', SC_MANAGER_CONNECT);
  if Scm = 0 then
  begin
    Result := False;
    Exit;
  end;

  try
    { Strictly targets TwineService only; never touches third-party services such as HappService. }
    Svc := OpenServiceW(Scm, '{#MySvcName}', Access);
    if Svc = 0 then
    begin
      { Service does not exist — already clean. }
      Result := True;
      Exit;
    end;

    try
      if (QueryServiceStatus(Svc, Status) <> 0) and (Status.dwCurrentState <> SERVICE_STOPPED) then
      begin
        ControlService(Svc, SERVICE_CONTROL_STOP, Status);
        for Attempts := 1 to 80 do
        begin
          Sleep(100);
          if (QueryServiceStatus(Svc, Status) <> 0) and (Status.dwCurrentState = SERVICE_STOPPED) then
            Break;
        end;
      end;

      if DeleteAfterStop then
      begin
        Result := (DeleteService(Svc) <> 0);
        Sleep(250);
      end;
    finally
      CloseServiceHandle(Svc);
    end;
  finally
    CloseServiceHandle(Scm);
  end;
end;

procedure ResetLoopbackProxyFallback();
var
  SubKey: string;
  ProxyEnable: Cardinal;
  ProxyServer: string;
  LowerSrv: string;
  BackupPath: string;
begin
  SubKey := 'Software\Microsoft\Windows\CurrentVersion\Internet Settings';
  BackupPath := ExpandConstant('{localappdata}\Twine\sysproxy-backup.json');
  ProxyEnable := 0;
  ProxyServer := '';

  RegQueryDWordValue(HKEY_CURRENT_USER, SubKey, 'ProxyEnable', ProxyEnable);
  RegQueryStringValue(HKEY_CURRENT_USER, SubKey, 'ProxyServer', ProxyServer);
  LowerSrv := Lowercase(Trim(ProxyServer));

  if FileExists(BackupPath) or
     ((ProxyEnable <> 0) and
      ((Pos('127.0.0.1:', LowerSrv) = 1) or
       (Pos('localhost:', LowerSrv) = 1) or
       (Pos('http=127.0.0.1:', LowerSrv) = 1))) then
  begin
    RegWriteDWordValue(HKEY_CURRENT_USER, SubKey, 'ProxyEnable', 0);
    if (Pos('127.0.0.1:', LowerSrv) > 0) or (Pos('localhost:', LowerSrv) > 0) then
      RegDeleteValue(HKEY_CURRENT_USER, SubKey, 'ProxyServer');
    if FileExists(BackupPath) then
      DeleteFile(BackupPath);
    InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0);
    InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0);
  end;
end;

procedure DeleteUriSchemeIfOwnedByTwine(const Scheme: string);
var
  CmdKey: string;
  CmdValue: string;
begin
  CmdKey := 'Software\Classes\' + Scheme + '\shell\open\command';
  CmdValue := '';
  if RegQueryStringValue(HKEY_CURRENT_USER, CmdKey, '', CmdValue) then
  begin
    if Pos('twine.exe', Lowercase(CmdValue)) > 0 then
    begin
      RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, 'Software\Classes\' + Scheme);
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  ExistingTwine: string;
  ExistingSvc: string;
  ResultCode: Integer;
begin
  NeedsRestart := False;
  Result := '';

  { Gracefully stop any running Twine instance and TwineService before overwriting files. }
  ExistingTwine := ExpandConstant('{app}\{#MyAppExeName}');
  StopTwineDesktop(ExistingTwine);

  ExistingSvc := ExpandConstant('{app}\{#MySvcExeName}');
  if FileExists(ExistingSvc) then
    Exec(ExistingSvc, '--stop', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  StopAndOptionalDeleteTwineService(False);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  TwineExe: string;
  SvcExe: string;
  UserDataDir: string;
  ResultCode: Integer;
  PromptText: string;
begin
  if CurUninstallStep = usUninstall then
  begin
    PurgeUserData := False;
    UserDataDir := ExpandConstant('{localappdata}\Twine');

    if HasCmdLineSwitch('/PURGEDATA') then
    begin
      PurgeUserData := True;
    end
    else if (not UninstallSilent()) and DirExists(UserDataDir) then
    begin
      PromptText :=
        'Do you also want to completely delete all Twine user data, subscriptions, settings, routing profiles, and rule caches?' + #13#10#13#10 +
        UserDataDir + #13#10#13#10 +
        'Click Yes for a complete zero-trace removal, or No to keep your settings and subscriptions.';
      if MsgBox(PromptText, mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES then
        PurgeUserData := True;
    end;

    TwineExe := ExpandConstant('{app}\{#MyAppExeName}');
    SvcExe := ExpandConstant('{app}\{#MySvcExeName}');

    { 1. Close running twine.exe cleanly }
    StopTwineDesktop(TwineExe);

    { 2. Restore / reset Windows System Proxy if owned by Twine }
    if FileExists(TwineExe) then
      Exec(TwineExe, '--uninstall-reset-proxy', '', SW_HIDE, ewWaitUntilTerminated, ResultCode)
    else
      ResetLoopbackProxyFallback();

    { 3. Stop and completely remove TwineService (with Win32 SCM verification) }
    if FileExists(SvcExe) then
      Exec(SvcExe, '--uninstall', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    StopAndOptionalDeleteTwineService(True);

    { 4. Clean Twine autostart and URI schemes (never touch third-party happ:// or vless:// handlers) }
    RegDeleteValue(HKEY_CURRENT_USER, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Twine');
    RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, 'Software\Classes\twine');
    DeleteUriSchemeIfOwnedByTwine('happ');
    DeleteUriSchemeIfOwnedByTwine('vless');
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    UserDataDir := ExpandConstant('{localappdata}\Twine');
    if PurgeUserData and DirExists(UserDataDir) then
    begin
      DelTree(UserDataDir, True, True, True);
    end;

    { Remove empty Twine directories without deleting unrelated files in custom install paths }
    RemoveDir(ExpandConstant('{app}\vendor\cores'));
    RemoveDir(ExpandConstant('{app}\vendor'));
    RemoveDir(ExpandConstant('{app}\LICENSES'));
    RemoveDir(ExpandConstant('{app}'));
  end;
end;

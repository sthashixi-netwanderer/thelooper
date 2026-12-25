; Compile with packaging/native/build.py and Inno Setup 6.3 or later.
[Setup]
AppId=org.thelooper.desktop
AppName=TheLooper
AppVersion={#AppVersion}
AppVerName=TheLooper {#AppVersion} (unsigned test build)
MinVersion=10.0.22000
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
PrivilegesRequired=admin
DefaultDirName={autopf}\TheLooper
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
RestartApplications=no
SetupIconFile={#PublicDir}\TheLooper.ico
UninstallDisplayIcon={app}\TheLooper.ico
Compression=lzma2
SolidCompression=yes

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked

[Files]
Source: "{#PublicDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Stage}\service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#Stage}\thelooper-gui.exe"; DestDir: "{app}"; Flags: ignoreversion; AfterInstall: StartService

[Icons]
Name: "{commonprograms}\TheLooper"; Filename: "{app}\thelooper-gui.exe"; IconFilename: "{app}\TheLooper.ico"
Name: "{commondesktop}\TheLooper"; Filename: "{app}\thelooper-gui.exe"; IconFilename: "{app}\TheLooper.ico"; Tasks: desktopicon

[UninstallDelete]
; Remove private runtime data, never the user's local GUI history.
Type: filesandordirs; Name: "{app}\service"
Type: dirifempty; Name: "{app}"

[Code]
const
  { Win32_ComputerSystem.UserName reports the console session, including when
    UAC used another account. Reject missing, system and unresolvable users. }
  ConsoleOwner =
    '$user = (Get-CimInstance -ClassName Win32_ComputerSystem).UserName; ' +
    'if ([string]::IsNullOrWhiteSpace($user)) { throw ''No console user'' }; ' +
    '$sid = ([Security.Principal.NTAccount]::new($user)).Translate([Security.Principal.SecurityIdentifier]).Value; ' +
    'if ($sid -notmatch ''^S-1-(5-21|12-1)-[0-9]+-[0-9]+-[0-9]+-[0-9]+$'') { throw ''Invalid console SID'' }; ';

  StopExisting =
    'if ($svc) { ' +
    '  if ($svc.Status -notin ''Stopped'', ''StopPending'') { $svc.Stop() }; ' +
    '  $svc.WaitForStatus(''Stopped'', [TimeSpan]::FromSeconds(65)); ' +
    '  $svc.Dispose(); ' +
    '}; ';

  PrivateDirectory =
    '$acl = [Security.AccessControl.DirectorySecurity]::new(); ' +
    '$acl.SetSecurityDescriptorSddlForm(''O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'', ''Access, Owner''); ' +
    '[void][IO.Directory]::CreateDirectory($app); ' +
    'if ([IO.File]::GetAttributes($app) -band [IO.FileAttributes]::ReparsePoint) { throw ''Invalid app path'' }; ' +
    '[void][IO.Directory]::CreateDirectory($dir, $acl); ' +
    'if ([IO.File]::GetAttributes($dir) -band [IO.FileAttributes]::ReparsePoint) { throw ''Invalid service path'' }; ' +
    '[IO.Directory]::SetAccessControl($dir, $acl); ' +
    'if (![IO.Directory]::GetAccessControl($dir).AreAccessRulesProtected) { throw ''Private ACL required'' }; ' +
    '[IO.File]::WriteAllText($pending, $sid, [Text.Encoding]::ASCII); ';

var
  Prepared, Started: Boolean;

function ServiceCommand(const Command: String): Boolean;
var
  Status: Integer;
  Script: String;
begin
  { Fixed paths only. Nothing from the command line, user or stage is
    interpolated into PowerShell. Use the in-box Windows PowerShell 5.1. }
  Script :=
    '$ErrorActionPreference = ''Stop''; ' +
    '$env:PSModulePath = $PSHOME + ''\Modules''; ' +
    'if (![Environment]::Is64BitProcess) { throw ''Expected x64'' }; ' +
    '$app = [IO.Path]::Combine([Environment]::GetFolderPath(''ProgramFiles''), ''TheLooper''); ' +
    '$dir = [IO.Path]::Combine($app, ''service''); ' +
    '$owner = [IO.Path]::Combine($dir, ''owner''); ' +
    '$pending = $owner + ''.pending''; $backup = $owner + ''.previous''; ' +
    '$bin = [string][char]34 + [IO.Path]::Combine($dir, ''thelooper-service.exe'') + [char]34; ' +
    '$svc = Get-Service -Name TheLooper -ErrorAction SilentlyContinue; ' +
    'if ($svc) { ' +
    '  $info = Get-CimInstance -ClassName Win32_Service -Filter ''Name=''''TheLooper''''''; ' +
    '  if ($info.PathName -ne $bin -or $info.StartName -ne ''LocalSystem'') { throw ''Service name conflict'' }; ' +
    '}; ' + Command;
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -Command "' + Script + '"',
    ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Status) and (Status = 0);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  { DisableDirPage does not disable /DIR. Never let it redirect service files. }
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\TheLooper')) <> 0 then
    Result := 'TheLooper requires its default Program Files directory.'
  else if not ServiceCommand(ConsoleOwner + PrivateDirectory +
    '[IO.File]::Delete($backup); if ($svc) { [IO.File]::Copy($owner, $backup) }; ' + StopExisting) then
    Result := 'Could not identify the console user, stop the existing service or secure its directory. Log in locally and retry.'
  else
    Prepared := True;
end;

procedure StartService;
begin
  if not ServiceCommand(ConsoleOwner +
    'if ([IO.File]::ReadAllText($pending) -ne $sid) { throw ''Console user changed'' }; ' +
    '[IO.File]::Copy($pending, $owner, $true); ' +
    'if ($svc) { Set-Service -Name TheLooper -StartupType Automatic } else { ' +
    '  New-Service -Name TheLooper -BinaryPathName $bin -StartupType Automatic; ' +
    '}; Start-Service -Name TheLooper; ' +
    '(Get-Service TheLooper).WaitForStatus(''Running'', [TimeSpan]::FromSeconds(30));') then
    RaiseException('Could not start TheLooper for the current console user. Retry setup.');
  Started := True;
end;

procedure DeinitializeSetup;
begin
  if not Prepared then Exit;
  if Started then
    ServiceCommand('[IO.File]::Delete($pending); [IO.File]::Delete($backup);')
  else if not ServiceCommand(StopExisting +
    'if ([IO.File]::Exists($backup)) { ' +
    '  [IO.File]::Copy($backup, $owner, $true); Start-Service -Name TheLooper; ' +
    '} else { ' +
    '  if ($svc) { & ($env:SystemRoot + ''\System32\sc.exe'') delete TheLooper }; ' +
    '  [IO.File]::Delete($owner); ' +
    '}; [IO.File]::Delete($pending); [IO.File]::Delete($backup);') then
    Log('TheLooper service recovery failed. Run setup again.');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
    if not ServiceCommand(StopExisting +
      'if ($svc) { & ($env:SystemRoot + ''\System32\sc.exe'') delete TheLooper; ' +
      '  if ($LASTEXITCODE -ne 0) { throw ''Could not delete service'' } }') then
      RaiseException('Could not stop and remove TheLooper. Retry uninstall.');
end;
